from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO


DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)"
    r"(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$"
)
KEY_HASH_PATTERN = re.compile(r"^[a-f0-9]{64}$")
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
MAX_SITE_FILES_PAYLOAD_BYTES = 2 * 1024 * 1024
MAX_FILE_CHUNK_BYTES = 1024 * 1024
MAX_PHP_SNIPPET_BYTES = 5 * 1024 * 1024


def domain_from_api_key(api_key: str) -> str:
    """Extract the exact DNS hostname from the handler's three-part per-site key."""
    if not isinstance(api_key, str):
        raise ValueError("The per-site API key must be a string.")
    parts = api_key.strip().split(".")
    if len(parts) != 3 or not KEY_HASH_PATTERN.fullmatch(parts[0]) or not KEY_HASH_PATTERN.fullmatch(parts[2]):
        raise ValueError("The per-site API key must contain three segments: 64-hex, Base64 domain, 64-hex.")
    try:
        raw_domain = base64.b64decode(parts[1], validate=True)
        domain = raw_domain.decode("ascii")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        raise ValueError("The middle API-key segment must be standard Base64 containing an ASCII DNS hostname.") from None
    if domain != domain.lower() or not DOMAIN_PATTERN.fullmatch(domain):
        raise ValueError("The hostname embedded in the API key is not a valid lowercase DNS domain.")
    return domain


def _redact(value: Any, secret: str) -> Any:
    if isinstance(value, str):
        return value.replace(secret, "[REDACTED]")
    if isinstance(value, list):
        return [_redact(item, secret) for item in value]
    if isinstance(value, dict):
        return {key: _redact(item, secret) for key, item in value.items()}
    return value


class SiteHandlerError(RuntimeError):
    """Structured, credential-redacted error returned by the PHP handler."""

    def __init__(
        self,
        message: str,
        *,
        http_status: int | None = None,
        error_code: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.http_status = http_status
        self.error_code = error_code
        self.payload = payload or {}


class SiteFileNotFoundError(SiteHandlerError):
    """The handler confirmed that the requested site path does not exist."""


class SiteUploadInterruptedError(SiteHandlerError):
    """A resumable upload is still stored on the site and can be continued."""

    def __init__(self, message: str, *, upload_id: str, received_bytes: int) -> None:
        super().__init__(message)
        self.upload_id = upload_id
        self.received_bytes = received_bytes


@dataclass(frozen=True)
class SiteHandlerResponse:
    http_status: int
    payload: dict[str, Any]
    endpoint: str

    @property
    def fs(self) -> dict[str, Any]:
        value = self.payload.get("fs", {})
        return value if isinstance(value, dict) else {}


class SiteHandlerClient:
    """Transport for DCH Site Files API v2 on /cloud-agent/handler.php.

    Requests use the actual handler contract:
      POST application/x-www-form-urlencoded
      X-Api-Key: <per-site key>
      dch_action=site_files_v1
      payload=<URL-encoded UTF-8 JSON object with an 'op' field>
    """

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str | None = None,
        timeout_seconds: int = 30,
        max_response_bytes: int = 16 * 1024 * 1024,
        allow_http_loopback_for_tests: bool = False,
    ) -> None:
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("A non-empty per-site API key is required.")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 300:
            raise ValueError("timeout_seconds must be an integer from 1 to 300.")
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or not 1 <= max_response_bytes <= MAX_RESPONSE_BYTES:
            raise ValueError(f"max_response_bytes must be an integer from 1 to {MAX_RESPONSE_BYTES}.")

        self.domain = domain_from_api_key(api_key)
        self._api_key = api_key.strip()
        origin = base_url.strip() if isinstance(base_url, str) and base_url.strip() else f"https://{self.domain}"
        parsed = urllib.parse.urlsplit(origin)
        if not parsed.scheme or not parsed.hostname:
            raise ValueError("base_url must be an absolute URL with a hostname.")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("base_url must not contain credentials, query parameters or a fragment.")
        if parsed.path not in ("", "/"):
            raise ValueError("base_url must contain only the site origin; handler path is fixed to /cloud-agent/handler.php.")
        if parsed.hostname.lower() != self.domain:
            raise ValueError(
                f"base_url hostname must match the domain embedded in the API key ({self.domain})."
            )

        is_loopback = parsed.hostname.lower() in {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme != "https" and not (
            allow_http_loopback_for_tests and parsed.scheme == "http" and is_loopback
        ):
            raise ValueError("The PHP handler must use HTTPS. HTTP is allowed only for loopback tests.")

        self.endpoint = origin.rstrip("/") + "/cloud-agent/handler.php"
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes

    @classmethod
    def from_environment(cls) -> "SiteHandlerClient":
        api_key = os.environ.get("SITE_HANDLER_API_KEY", "")
        base_url = os.environ.get("SITE_HANDLER_BASE_URL") or None
        timeout_raw = os.environ.get("SITE_HANDLER_TIMEOUT_SECONDS", "30")
        try:
            timeout = int(timeout_raw)
        except (TypeError, ValueError):
            raise ValueError("SITE_HANDLER_TIMEOUT_SECONDS must be an integer.") from None
        # The hostname is derived from the exact per-site key; an optional URL
        # can only confirm the same hostname, never redirect the key to another site.
        return cls(api_key=api_key, base_url=base_url, timeout_seconds=timeout)

    def post_json(self, payload: dict[str, Any]) -> SiteHandlerResponse:
        if not isinstance(payload, dict):
            raise TypeError("The Site Files API payload must be a JSON object.")
        operation = payload.get("op")
        if not isinstance(operation, str) or not operation:
            raise ValueError("Every Site Files API payload must contain a non-empty string field 'op'.")

        try:
            json_payload = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            if len(json_payload.encode("utf-8")) > MAX_SITE_FILES_PAYLOAD_BYTES:
                raise ValueError("Site Files API JSON payload exceeds the 2 MiB server limit.")
            form = urllib.parse.urlencode({
                "dch_action": "site_files_v1",
                "payload": json_payload,
            }).encode("ascii")
        except (TypeError, ValueError, UnicodeEncodeError) as exc:
            raise ValueError(f"Site Files API payload cannot be encoded: {type(exc).__name__}") from exc

        request = urllib.request.Request(
            self.endpoint,
            data=form,
            method="POST",
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
                "X-Api-Key": self._api_key,
                "User-Agent": "CloudSandboxSiteFilesApi/2.0",
            },
        )

        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                raw = response.read(self.max_response_bytes + 1)
                status = response.status
                content_type = response.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            try:
                raw_error = exc.read(min(self.max_response_bytes, 1024 * 1024))
                error_body = json.loads(raw_error.decode("utf-8-sig")) if raw_error else {}
            except (UnicodeDecodeError, json.JSONDecodeError, OSError):
                error_body = {}
            if not isinstance(error_body, dict):
                error_body = {}
            safe_body = _redact(error_body, self._api_key)
            error_code = safe_body.get("error_code")
            message = safe_body.get("message")
            if not isinstance(message, str) or not message:
                message = f"PHP handler returned HTTP {exc.code}."
            error_type = SiteFileNotFoundError if exc.code == 404 and error_code == "file_not_found" else SiteHandlerError
            raise error_type(
                message,
                http_status=exc.code,
                error_code=error_code if isinstance(error_code, str) else None,
                payload=safe_body,
            ) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise SiteHandlerError(
                f"Could not reach PHP handler ({type(exc).__name__})."
            ) from None

        if len(raw) > self.max_response_bytes:
            raise SiteHandlerError(
                f"PHP handler response exceeds the {self.max_response_bytes}-byte limit.",
                http_status=status,
            )
        if not 200 <= status < 300:
            raise SiteHandlerError(f"PHP handler returned unexpected HTTP status {status}.", http_status=status)
        if "json" not in content_type.lower():
            raise SiteHandlerError(
                f"PHP handler must return JSON; received Content-Type {content_type or '<missing>'}.",
                http_status=status,
            )

        try:
            result = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise SiteHandlerError(
                "PHP handler returned an invalid UTF-8 JSON response.",
                http_status=status,
            ) from None
        if not isinstance(result, dict):
            raise SiteHandlerError("PHP handler response must be a JSON object.", http_status=status)

        result = _redact(result, self._api_key)
        if result.get("ok") is not True:
            error_code = result.get("error_code")
            message = result.get("message")
            if not isinstance(message, str) or not message:
                message = "PHP handler rejected the Site Files API operation."
            error_type = SiteFileNotFoundError if error_code == "file_not_found" else SiteHandlerError
            raise error_type(
                message,
                http_status=status,
                error_code=error_code if isinstance(error_code, str) else None,
                payload=result,
            )

        return SiteHandlerResponse(http_status=status, payload=result, endpoint=self.endpoint)

    def _post_form(
        self,
        fields: dict[str, str],
        *,
        timeout_seconds: int | None = None,
    ) -> SiteHandlerResponse:
        """POST a legacy handler form route using the same per-site key and endpoint."""
        if not isinstance(fields, dict) or not fields or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in fields.items()
        ):
            raise TypeError("Handler form fields must be a non-empty string mapping.")
        timeout = self.timeout_seconds if timeout_seconds is None else timeout_seconds
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 300:
            raise ValueError("timeout_seconds must be an integer from 1 to 300.")
        encoded = urllib.parse.urlencode(fields).encode("ascii")
        request = urllib.request.Request(
            self.endpoint,
            data=encoded,
            method="POST",
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
                "X-Api-Key": self._api_key,
                "User-Agent": "CloudSandboxSiteHandler/2.0",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read(self.max_response_bytes + 1)
                status = response.status
                content_type = response.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            try:
                raw_error = exc.read(min(self.max_response_bytes, 1024 * 1024))
                error_body = json.loads(raw_error.decode("utf-8-sig")) if raw_error else {}
            except (UnicodeDecodeError, json.JSONDecodeError, OSError):
                error_body = {}
            if not isinstance(error_body, dict):
                error_body = {}
            safe_body = _redact(error_body, self._api_key)
            message = safe_body.get("message")
            if not isinstance(message, str) or not message:
                message = f"PHP handler returned HTTP {exc.code}."
            raise SiteHandlerError(
                message,
                http_status=exc.code,
                error_code=safe_body.get("error_code") if isinstance(safe_body.get("error_code"), str) else None,
                payload=safe_body,
            ) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise SiteHandlerError(f"Could not reach PHP handler ({type(exc).__name__}).") from None

        if len(raw) > self.max_response_bytes:
            raise SiteHandlerError(
                f"PHP handler response exceeds the {self.max_response_bytes}-byte limit.",
                http_status=status,
            )
        if "json" not in content_type.lower():
            raise SiteHandlerError(
                f"PHP handler must return JSON; received Content-Type {content_type or '<missing>'}.",
                http_status=status,
            )
        try:
            result = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise SiteHandlerError("PHP handler returned an invalid UTF-8 JSON response.", http_status=status) from None
        if not isinstance(result, dict):
            raise SiteHandlerError("PHP handler response must be a JSON object.", http_status=status)
        result = _redact(result, self._api_key)
        if result.get("ok") is not True:
            message = result.get("message")
            if not isinstance(message, str) or not message:
                message = "PHP handler rejected the request."
            raise SiteHandlerError(
                message,
                http_status=status,
                error_code=result.get("error_code") if isinstance(result.get("error_code"), str) else None,
                payload=result,
            )
        return SiteHandlerResponse(http_status=status, payload=result, endpoint=self.endpoint)

    def handler_capabilities(self) -> dict[str, Any]:
        """Read handler-level capabilities, including whether PHP CLI execution is available."""
        return self._post_form({"dch_action": "handler_capabilities_v2"}).payload

    def execute_php(self, code: str, *, request_timeout_seconds: int = 45) -> dict[str, Any]:
        """Run a temporary PHP script through the handler's existing _sandbox/ executor.

        The handler fixes its PHP subprocess timeout to 30 seconds. The longer
        request timeout only leaves room for upload, lint, startup and response.
        """
        if not isinstance(code, str) or not code.strip():
            raise ValueError("PHP code must be a non-empty string.")
        if isinstance(request_timeout_seconds, bool) or not isinstance(request_timeout_seconds, int) or not 1 <= request_timeout_seconds <= 300:
            raise ValueError("request_timeout_seconds must be an integer from 1 to 300.")
        body = code.replace("\r\n", "\n").replace("\r", "\n")
        if body.startswith("\ufeff"):
            body = body[1:]
        if not body.lstrip().startswith("<?php"):
            body = "<?php\n" + body
        remote_path = "_sandbox/cloud-sandbox-" + secrets.token_hex(12) + ".php"
        while True:
            marker = "DCH_EOF_" + secrets.token_hex(8)
            if marker not in body:
                break
        wrapper = (
            "<?php\n"
            + "const FILE_PATH = '" + remote_path + "';\n"
            + "const FILE_CONTENT = <<<'"
            + marker
            + "'\n"
            + body
            + "\n"
            + marker
            + ";\n"
        )
        if len(wrapper.encode("utf-8")) > MAX_PHP_SNIPPET_BYTES:
            raise ValueError(
                f"PHP wrapper exceeds the handler's {MAX_PHP_SNIPPET_BYTES}-byte snippet limit."
            )
        response = self._post_form(
            {"code": wrapper, "run": "1"},
            timeout_seconds=request_timeout_seconds,
        )
        return response.payload


class SiteFilesApiClient:
    """Typed convenience methods for the documented DCH Site Files API v2."""

    def __init__(self, transport: SiteHandlerClient) -> None:
        if not isinstance(transport, SiteHandlerClient):
            raise TypeError("transport must be a SiteHandlerClient.")
        self.transport = transport
        self._capabilities_cache: dict[str, Any] | None = None

    @classmethod
    def from_environment(cls) -> "SiteFilesApiClient":
        return cls(SiteHandlerClient.from_environment())

    @staticmethod
    def _path(path: str, *, allow_root: bool = False) -> str:
        if not isinstance(path, str):
            raise TypeError("Site file path must be a string.")
        if path == "" and allow_root:
            return ""
        if (
            not path
            or path.startswith("/")
            or "\\" in path
            or "\x00" in path
            or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            raise ValueError("Site file paths must be relative to the site root and cannot contain traversal segments.")
        return path

    def call(self, operation: str, **fields: Any) -> dict[str, Any]:
        if "op" in fields:
            raise ValueError("Do not override the operation field.")
        response = self.transport.post_json({"op": operation, **fields})
        return response.fs

    def handler_capabilities(self) -> dict[str, Any]:
        return self.transport.handler_capabilities()

    def execute_php(self, code: str, *, request_timeout_seconds: int = 45) -> dict[str, Any]:
        return self.transport.execute_php(code, request_timeout_seconds=request_timeout_seconds)

    def ping(self) -> dict[str, Any]:
        return self.call("ping")

    def capabilities(self, *, refresh: bool = False) -> dict[str, Any]:
        if self._capabilities_cache is None or refresh:
            self._capabilities_cache = self.call("capabilities")
        return self._capabilities_cache

    def _require_feature(self, feature: str) -> None:
        capabilities = self.capabilities()
        features = capabilities.get("features", {})
        if not isinstance(features, dict) or features.get(feature) is not True:
            raise SiteHandlerError(
                f"The selected site handler does not advertise the required capability: {feature}."
            )

    def list_dir(self, path: str = "", *, limit: int = 200, cursor: int = 0) -> dict[str, Any]:
        path = self._path(path, allow_root=True)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("list limit must be an integer from 1 to 1000.")
        if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
            raise ValueError("list cursor must be a non-negative integer.")
        return self.call("list", path=path, limit=limit, cursor=cursor)

    def walk(
        self,
        path: str = "",
        *,
        limit: int = 200,
        cursor: int = 0,
        scan_id: str | None = None,
        max_depth: int = 64,
        max_entries: int = 500_000,
        include_hidden: bool = True,
    ) -> dict[str, Any]:
        path = self._path(path, allow_root=True)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("walk limit must be an integer from 1 to 500.")
        if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
            raise ValueError("walk cursor must be a non-negative integer.")
        if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 0 <= max_depth <= 128:
            raise ValueError("walk max_depth must be an integer from 0 to 128.")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or not 1 <= max_entries <= 500_000:
            raise ValueError("walk max_entries must be an integer from 1 to 500000.")
        if not isinstance(include_hidden, bool):
            raise ValueError("walk include_hidden must be boolean.")
        fields: dict[str, Any] = {
            "path": path, "limit": limit, "cursor": cursor,
            "max_depth": max_depth, "max_entries": max_entries,
            "include_hidden": include_hidden,
        }
        if scan_id is not None:
            fields["scan_id"] = scan_id
        return self.call("walk", **fields)

    def walk_all(
        self,
        path: str = "",
        *,
        limit: int = 500,
        max_depth: int = 64,
        max_entries: int = 500_000,
        include_hidden: bool = True,
    ) -> list[dict[str, Any]]:
        first = self.walk(
            path,
            limit=limit,
            max_depth=max_depth,
            max_entries=max_entries,
            include_hidden=include_hidden,
        )
        items = list(first.get("items", []))
        scan_id = first.get("scan_id")
        if first.get("truncated") is True or first.get("scan_truncated") is True:
            raise SiteHandlerError("Recursive inventory hit the max_entries limit and is incomplete.")
        try:
            while first.get("has_more") is True:
                if not isinstance(scan_id, str) or not scan_id:
                    raise SiteHandlerError(
                        "The site handler cannot continue a multi-page walk because inventory snapshots are unavailable."
                    )
                cursor = first.get("next_cursor")
                if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
                    raise SiteHandlerError("The site handler returned an invalid walk next_cursor.")
                first = self.walk(
                    path,
                    limit=limit,
                    cursor=cursor,
                    scan_id=scan_id,
                    max_depth=max_depth,
                    max_entries=max_entries,
                    include_hidden=include_hidden,
                )
                if first.get("truncated") is True or first.get("scan_truncated") is True:
                    raise SiteHandlerError("Recursive inventory hit the max_entries limit and is incomplete.")
                items.extend(first.get("items", []))
            return items
        finally:
            if isinstance(scan_id, str) and scan_id:
                self.walk_close(scan_id)

    def walk_close(self, scan_id: str) -> dict[str, Any]:
        if not isinstance(scan_id, str) or not re.fullmatch(r"[a-f0-9]{32}", scan_id):
            raise ValueError("scan_id must be a 32-character lowercase hex ID.")
        return self.call("walk_close", scan_id=scan_id)

    def stat(self, path: str) -> dict[str, Any]:
        return self.call("stat", path=self._path(path))

    def exists(self, path: str) -> bool:
        try:
            self.stat(path)
            return True
        except SiteFileNotFoundError:
            return False

    def hash(self, path: str) -> dict[str, Any]:
        return self.call("hash", path=self._path(path))

    def read_chunk(self, path: str, *, offset: int = 0, limit: int = MAX_FILE_CHUNK_BYTES) -> dict[str, Any]:
        path = self._path(path)
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("read offset must be a non-negative integer.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_FILE_CHUNK_BYTES:
            raise ValueError("read limit must be an integer from 1 to 1 MiB.")
        return self.call("read", path=path, offset=offset, limit=limit)

    def read_bytes(self, path: str) -> bytes:
        chunks = bytearray()
        offset = 0
        while True:
            result = self.read_chunk(path, offset=offset, limit=MAX_FILE_CHUNK_BYTES)
            encoded = result.get("content_base64")
            if not isinstance(encoded, str):
                raise SiteHandlerError("Site Files API read response is missing content_base64.")
            try:
                block = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError):
                raise SiteHandlerError("Site Files API read response contains invalid Base64.") from None
            if len(block) > MAX_FILE_CHUNK_BYTES:
                raise SiteHandlerError("Site Files API read response exceeds the 1 MiB chunk limit.")
            chunks.extend(block)
            offset += len(block)
            if result.get("eof") is True:
                return bytes(chunks)
            if not block:
                raise SiteHandlerError("Site Files API read did not reach EOF and returned an empty chunk.")

    def write_bytes(self, path: str, content: bytes, *, create_parents: bool = True) -> dict[str, Any]:
        path = self._path(path)
        if not isinstance(content, (bytes, bytearray, memoryview)):
            raise TypeError("content must be bytes-like.")
        if not isinstance(create_parents, bool):
            raise ValueError("create_parents must be boolean.")
        raw = bytes(content)
        if len(raw) > MAX_FILE_CHUNK_BYTES:
            raise ValueError("Single-request Site Files API write is limited to 1 MiB; use upload_file for larger files.")
        return self.call(
            "write",
            path=path,
            content_base64=base64.b64encode(raw).decode("ascii"),
            create_parents=create_parents,
        )

    @staticmethod
    def _source_stream(source: str | Path | BinaryIO) -> tuple[BinaryIO, bool]:
        owns_stream = isinstance(source, (str, Path))
        if owns_stream:
            stream = Path(source).open("rb")
        else:
            stream = source
        if not hasattr(stream, "read") or not hasattr(stream, "seek"):
            if owns_stream:
                stream.close()
            raise TypeError("Upload source must be a seekable binary file or file-like object.")
        try:
            start = stream.tell()
        except (OSError, AttributeError):
            if owns_stream:
                stream.close()
            raise ValueError("Upload source must support tell() and seek(0).") from None
        if start != 0:
            if owns_stream:
                stream.close()
            raise ValueError("Upload source stream must be positioned at its beginning.")
        return stream, owns_stream

    @staticmethod
    def _source_hash(stream: BinaryIO, chunk_bytes: int) -> tuple[int, str]:
        hasher = hashlib.sha256()
        total_bytes = 0
        while True:
            block = stream.read(chunk_bytes)
            if not block:
                break
            if not isinstance(block, (bytes, bytearray)):
                raise TypeError("Upload source must be opened in binary mode.")
            total_bytes += len(block)
            hasher.update(block)
        stream.seek(0)
        return total_bytes, hasher.hexdigest()

    def upload_status(self, upload_id: str) -> dict[str, Any]:
        if not isinstance(upload_id, str) or not re.fullmatch(r"[a-f0-9]{32}", upload_id):
            raise ValueError("upload_id must be a 32-character lowercase hex ID.")
        return self.call("upload_status", upload_id=upload_id)

    def abort_upload(self, upload_id: str) -> dict[str, Any]:
        if not isinstance(upload_id, str) or not re.fullmatch(r"[a-f0-9]{32}", upload_id):
            raise ValueError("upload_id must be a 32-character lowercase hex ID.")
        return self.call("upload_abort", upload_id=upload_id)

    def _finish_upload(
        self,
        upload_id: str,
        stream: BinaryIO,
        *,
        total_bytes: int,
        expected_hash: str,
        chunk_bytes: int,
    ) -> dict[str, Any]:
        status = self.upload_status(upload_id)
        if status.get("total_bytes") != total_bytes or status.get("sha256") != expected_hash:
            raise SiteHandlerError(
                "The local upload source does not match the existing server-side upload session."
            )
        offset = status.get("received_bytes")
        if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= total_bytes:
            raise SiteHandlerError("Site Files API upload_status returned an invalid received_bytes offset.")
        stream.seek(offset)
        try:
            while offset < total_bytes:
                block = stream.read(min(chunk_bytes, total_bytes - offset))
                if not block:
                    raise SiteHandlerError("The local upload source ended before total_bytes.")
                chunk_result = self.call(
                    "upload_chunk",
                    upload_id=upload_id,
                    offset=offset,
                    content_base64=base64.b64encode(block).decode("ascii"),
                )
                next_offset = chunk_result.get("received_bytes", offset + len(block))
                if isinstance(next_offset, bool) or not isinstance(next_offset, int) or next_offset != offset + len(block):
                    raise SiteHandlerError("Site Files API upload_chunk returned an unexpected received_bytes offset.")
                offset = next_offset
        except Exception as exc:
            try:
                latest = self.upload_status(upload_id)
                latest_offset = latest.get("received_bytes", offset)
                if isinstance(latest_offset, int) and not isinstance(latest_offset, bool):
                    offset = latest_offset
            except Exception:
                pass
            raise SiteUploadInterruptedError(
                f"Upload was interrupted ({type(exc).__name__}); resume it with upload_id={upload_id}.",
                upload_id=upload_id,
                received_bytes=offset,
            ) from exc

        try:
            committed = self.call("upload_commit", upload_id=upload_id)
        except Exception as exc:
            raise SiteUploadInterruptedError(
                f"Upload data is complete but commit was not confirmed; check or resume upload_id={upload_id}.",
                upload_id=upload_id,
                received_bytes=total_bytes,
            ) from exc

        if (
            committed.get("sha256") != expected_hash
            or committed.get("bytes") != total_bytes
            or committed.get("committed") is not True
        ):
            raise SiteHandlerError("Site Files API upload_commit result does not match local bytes, SHA-256 and committed flag.")
        return committed

    def upload_file(
        self,
        path: str,
        source: str | Path | BinaryIO,
        *,
        overwrite: bool = False,
        expected_target_sha256: str | None = None,
        create_parents: bool = True,
        chunk_bytes: int = MAX_FILE_CHUNK_BYTES,
    ) -> dict[str, Any]:
        path = self._path(path)
        self._require_feature("resumable_upload")
        if isinstance(chunk_bytes, bool) or not isinstance(chunk_bytes, int) or not 1 <= chunk_bytes <= MAX_FILE_CHUNK_BYTES:
            raise ValueError("chunk_bytes must be an integer from 1 to 1 MiB.")
        if not isinstance(overwrite, bool) or not isinstance(create_parents, bool):
            raise ValueError("overwrite and create_parents must be boolean.")
        if expected_target_sha256 is not None and not re.fullmatch(r"[a-fA-F0-9]{64}", expected_target_sha256):
            raise ValueError("expected_target_sha256 must be a 64-character hexadecimal SHA-256.")
        stream, owns_stream = self._source_stream(source)
        try:
            total_bytes, expected_hash = self._source_hash(stream, chunk_bytes)
            begin = self.call(
                "upload_begin",
                path=path,
                total_bytes=total_bytes,
                sha256=expected_hash,
                create_parents=create_parents,
                overwrite=overwrite,
                expected_target_sha256=expected_target_sha256 or "",
            )
            upload_id = begin.get("upload_id")
            if not isinstance(upload_id, str) or not re.fullmatch(r"[a-f0-9]{32}", upload_id):
                raise SiteHandlerError("Site Files API upload_begin did not return a valid upload_id.")
            return self._finish_upload(
                upload_id, stream,
                total_bytes=total_bytes,
                expected_hash=expected_hash,
                chunk_bytes=chunk_bytes,
            )
        finally:
            if owns_stream:
                stream.close()

    def resume_upload(
        self,
        upload_id: str,
        source: str | Path | BinaryIO,
        *,
        chunk_bytes: int = MAX_FILE_CHUNK_BYTES,
    ) -> dict[str, Any]:
        self._require_feature("resumable_upload")
        if not isinstance(upload_id, str) or not re.fullmatch(r"[a-f0-9]{32}", upload_id):
            raise ValueError("upload_id must be a 32-character lowercase hex ID.")
        if isinstance(chunk_bytes, bool) or not isinstance(chunk_bytes, int) or not 1 <= chunk_bytes <= MAX_FILE_CHUNK_BYTES:
            raise ValueError("chunk_bytes must be an integer from 1 to 1 MiB.")
        stream, owns_stream = self._source_stream(source)
        try:
            total_bytes, expected_hash = self._source_hash(stream, chunk_bytes)
            return self._finish_upload(
                upload_id, stream,
                total_bytes=total_bytes,
                expected_hash=expected_hash,
                chunk_bytes=chunk_bytes,
            )
        finally:
            if owns_stream:
                stream.close()

    def delete(self, path: str) -> dict[str, Any]:
        return self.call("delete", path=self._path(path))

    def mkdir(self, path: str, *, parents: bool = True) -> dict[str, Any]:
        return self.call("mkdir", path=self._path(path), parents=parents)

    def rmdir(self, path: str) -> dict[str, Any]:
        return self.call("rmdir", path=self._path(path))

    def copy(self, path: str, destination: str, *, create_parents: bool = True) -> dict[str, Any]:
        return self.call("copy", path=self._path(path), destination=self._path(destination), create_parents=create_parents)

    def move(self, path: str, destination: str, *, create_parents: bool = True) -> dict[str, Any]:
        return self.call("move", path=self._path(path), destination=self._path(destination), create_parents=create_parents)

    def backup_list(self, *, limit: int = 100, cursor: int = 0) -> dict[str, Any]:
        self._require_feature("backup_list_restore")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("backup_list limit must be from 1 to 100.")
        if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
            raise ValueError("backup_list cursor must be non-negative.")
        return self.call("backup_list", limit=limit, cursor=cursor)

    def backup_restore(
        self,
        backup_id: str,
        destination: str,
        *,
        expected_target_sha256: str | None = None,
    ) -> dict[str, Any]:
        self._require_feature("backup_list_restore")
        if expected_target_sha256 is not None and not re.fullmatch(r"[a-fA-F0-9]{64}", expected_target_sha256):
            raise ValueError("expected_target_sha256 must be a 64-character SHA-256.")
        return self.call(
            "backup_restore",
            backup_id=backup_id,
            destination=self._path(destination),
            expected_target_sha256=expected_target_sha256 or "",
        )

    def zip_create(
        self,
        path: str,
        destination: str,
        *,
        overwrite: bool = False,
        include_hidden: bool = True,
        exclude: list[str] | None = None,
    ) -> dict[str, Any]:
        self._require_feature("zip_create")
        if not isinstance(overwrite, bool) or not isinstance(include_hidden, bool):
            raise ValueError("zip_create overwrite and include_hidden must be boolean.")
        if exclude is None:
            exclude = []
        if not isinstance(exclude, list) or not all(isinstance(item, str) for item in exclude) or len(exclude) > 200:
            raise ValueError("zip_create exclude must be an array of up to 200 strings.")
        return self.call(
            "zip_create",
            path=self._path(path, allow_root=True),
            destination=self._path(destination),
            overwrite=overwrite,
            include_hidden=include_hidden,
            exclude=exclude,
        )

    def zip_list(self, path: str, *, limit: int = 200, cursor: int = 0) -> dict[str, Any]:
        self._require_feature("zip_list_test_extract")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("zip_list limit must be from 1 to 1000.")
        if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
            raise ValueError("zip_list cursor must be non-negative.")
        return self.call("zip_list", path=self._path(path), limit=limit, cursor=cursor)

    def zip_test(self, path: str) -> dict[str, Any]:
        self._require_feature("zip_list_test_extract")
        return self.call("zip_test", path=self._path(path))

    def zip_extract(self, path: str, destination: str, *, overwrite: bool = False) -> dict[str, Any]:
        self._require_feature("zip_list_test_extract")
        if not isinstance(overwrite, bool):
            raise ValueError("zip_extract overwrite must be boolean.")
        return self.call("zip_extract", path=self._path(path), destination=self._path(destination), overwrite=overwrite)

    def db_initialize(self, *, create_test_table: bool = False) -> dict[str, Any]:
        """Initialize the fixed idempotency ledger; optionally create the isolated test table.

        The handler accepts no caller-supplied SQL or table names for this operation.
        A test table is created only when the caller explicitly opts in.
        """
        if not isinstance(create_test_table, bool):
            raise TypeError("create_test_table must be a boolean.")
        self._require_feature("database_initialize")
        result = self.call("db_initialize", create_test_table=create_test_table)
        if not isinstance(result, dict) or result.get("idempotency_ready") is not True:
            raise SiteHandlerError("The handler did not confirm that database idempotency is ready.")
        test_table = result.get("test_table")
        if create_test_table and (
            not isinstance(test_table, dict)
            or test_table.get("available") is not True
            or test_table.get("table") != "__dch_sandbox_test_records"
        ):
            raise SiteHandlerError("The handler did not confirm the fixed sandbox test table.")
        # The idempotency capability changes from false to true after first setup.
        self._capabilities_cache = None
        refreshed = self.capabilities(refresh=True)
        features = refreshed.get("features", {})
        if not isinstance(features, dict) or features.get("database_idempotency") is not True:
            raise SiteHandlerError("The handler created the ledger but still does not advertise database_idempotency.")
        return result

    def db_ping(self) -> dict[str, Any]:
        self._require_feature("database")
        return self.call("db_ping")

    def db_schema(self, *, limit: int = 50, cursor: int = 0) -> dict[str, Any]:
        self._require_feature("database")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("db_schema limit must be from 1 to 100.")
        if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
            raise ValueError("db_schema cursor must be non-negative.")
        return self.call("db_schema", limit=limit, cursor=cursor)

    def db_query(
        self,
        sql: str,
        *,
        params: list[Any] | dict[str, Any] | None = None,
        max_rows: int = 100,
        offset: int = 0,
        max_bytes: int = 128 * 1024,
    ) -> dict[str, Any]:
        self._require_feature("database")
        if not isinstance(sql, str) or not sql.strip() or len(sql.encode("utf-8")) > 200_000:
            raise ValueError("db_query sql must be non-empty UTF-8 text up to 200000 bytes.")
        if not re.match(r"^\s*(SELECT|SHOW|DESCRIBE|DESC|EXPLAIN)(?:\s|$)", sql, re.IGNORECASE):
            raise ValueError("db_query is limited to SELECT, SHOW, DESCRIBE, DESC and EXPLAIN.")
        normalized_sql = sql.strip()
        if normalized_sql.endswith(";"):
            normalized_sql = normalized_sql[:-1].rstrip()
        if (
            ";" in normalized_sql
            or "--" in normalized_sql
            or "/*" in normalized_sql
            or "*/" in normalized_sql
            or any(line.lstrip().startswith("#") for line in normalized_sql.splitlines())
        ):
            raise ValueError("db_query accepts one read-only SQL statement without comments.")
        if params is None:
            params = []
        if not isinstance(params, (list, dict)):
            raise ValueError("db_query params must be a JSON array or object.")
        parameter_values = params.values() if isinstance(params, dict) else params
        if any(value is not None and not isinstance(value, (str, int, float, bool)) for value in parameter_values):
            raise ValueError("db_query parameters must be scalar values or NULL.")
        if isinstance(max_rows, bool) or not isinstance(max_rows, int) or not 1 <= max_rows <= 2000:
            raise ValueError("db_query max_rows must be from 1 to 2000.")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("db_query offset must be non-negative.")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1024 <= max_bytes <= 128 * 1024:
            raise ValueError("db_query max_bytes must be from 1024 to 131072.")
        return self.call(
            "db_query", sql=sql, params=params,
            max_rows=max_rows, offset=offset, max_bytes=max_bytes,
        )

    def db_execute(
        self,
        statements: list[str | dict[str, Any]],
        *,
        operation_id: str | None = None,
    ) -> dict[str, Any]:
        self._require_feature("database_write")
        self._require_feature("database_table_backups")
        self._require_feature("database_idempotency")
        if not isinstance(statements, list) or not 1 <= len(statements) <= 100:
            raise ValueError("db_execute accepts 1–100 SQL statements.")
        normalized_statements: list[Any] = []
        for statement_number, item in enumerate(statements, start=1):
            if isinstance(item, str):
                sql = item
                statement: dict[str, Any] = {"sql": sql}
            elif isinstance(item, dict):
                if set(item) - {"sql", "params"}:
                    raise ValueError("db_execute statement objects may contain only sql and params.")
                sql = item.get("sql")
                if not isinstance(sql, str):
                    raise ValueError("Each db_execute object must contain a non-empty sql string.")
                statement = dict(item)
            else:
                raise TypeError("db_execute statements must be SQL strings or objects with sql/params.")

            if not isinstance(sql, str) or not sql.strip() or len(sql.encode("utf-8")) > 200_000:
                raise ValueError("db_execute statement must be non-empty UTF-8 SQL up to 200000 bytes.")
            normalized_sql = sql.strip()
            if normalized_sql.endswith(";"):
                normalized_sql = normalized_sql[:-1].rstrip()
            if (
                ";" in normalized_sql
                or "--" in normalized_sql
                or "/*" in normalized_sql
                or "*/" in normalized_sql
                or any(line.lstrip().startswith("#") for line in normalized_sql.splitlines())
                or normalized_sql.split(None, 1)[0].upper() not in {"INSERT", "REPLACE", "UPDATE", "DELETE"}
            ):
                raise ValueError("db_execute accepts only one INSERT/REPLACE/UPDATE/DELETE statement without SQL comments.")
            if "params" in statement:
                params = statement["params"]
                if not isinstance(params, (list, dict)):
                    raise ValueError("db_execute statement params must be an array or object.")
                for value in (params.values() if isinstance(params, dict) else params):
                    if value is not None and not isinstance(value, (str, int, float, bool, dict)):
                        raise ValueError("db_execute parameters must be scalar, NULL or valid $ref objects.")
                    if isinstance(value, dict) and (
                        set(value) != {"$ref"}
                        or not isinstance(value["$ref"], dict)
                        or set(value["$ref"]) != {"statement", "field"}
                        or isinstance(value["$ref"].get("statement"), bool)
                        or not isinstance(value["$ref"].get("statement"), int)
                        or not 1 <= value["$ref"].get("statement") < statement_number
                        or value["$ref"].get("field") not in {"last_insert_id", "affected_rows"}
                    ):
                        raise ValueError("db_execute contains an invalid $ref parameter.")
            normalized_statements.append(statement)

        if (
            not isinstance(operation_id, str)
            or not 16 <= len(operation_id) <= 128
            or not re.fullmatch(r"[A-Za-z0-9._:-]+", operation_id)
        ):
            raise ValueError(
                "db_execute requires an idempotency operation_id (16–128 safe characters)."
            )
        payload: dict[str, Any] = {
            "statements": normalized_statements,
            "operation_id": operation_id,
        }
        return self.call("db_execute", **payload)

    def db_export_create(self) -> dict[str, Any]:
        self._require_feature("database_export")
        return self.call("db_export_create")

    def db_export_read(self, export_id: str, *, offset: int = 0, limit: int = MAX_FILE_CHUNK_BYTES) -> dict[str, Any]:
        self._require_feature("database_export")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("db_export_read offset must be non-negative.")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_FILE_CHUNK_BYTES:
            raise ValueError("db_export_read limit must be from 1 to 1 MiB.")
        return self.call("db_export_read", export_id=export_id, offset=offset, limit=limit)

    def db_export_bytes(self, export_id: str) -> bytes:
        self._require_feature("database_export")
        chunks = bytearray()
        offset = 0
        while True:
            result = self.db_export_read(export_id, offset=offset)
            encoded = result.get("content_base64")
            if not isinstance(encoded, str):
                raise SiteHandlerError("db_export_read response is missing content_base64.")
            try:
                block = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError):
                raise SiteHandlerError("db_export_read returned invalid Base64.") from None
            chunks.extend(block)
            offset += len(block)
            if result.get("eof") is True:
                return bytes(chunks)
            if not block:
                raise SiteHandlerError("db_export_read returned an empty non-final page.")

    def db_export_delete(self, export_id: str) -> dict[str, Any]:
        self._require_feature("database_export")
        return self.call("db_export_delete", export_id=export_id)

    def db_backup_list(self, *, limit: int = 50, cursor: int = 0) -> dict[str, Any]:
        self._require_feature("database_table_backups")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("db_backup_list limit must be from 1 to 100.")
        if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
            raise ValueError("db_backup_list cursor must be non-negative.")
        return self.call("db_backup_list", limit=limit, cursor=cursor)

    def db_backup_restore(self, backup_id: str) -> dict[str, Any]:
        self._require_feature("database_table_backups")
        return self.call("db_backup_restore", backup_id=backup_id)

    def db_backup_restore_group(self, backup_ids: list[str]) -> dict[str, Any]:
        self._require_feature("database_group_restore")
        if not isinstance(backup_ids, list) or not 1 <= len(backup_ids) <= 512 or not all(isinstance(x, str) for x in backup_ids):
            raise ValueError("db_backup_restore_group accepts 1–512 backup ID strings.")
        return self.call("db_backup_restore_group", backup_ids=backup_ids)

    def db_backup_delete(self, backup_id: str) -> dict[str, Any]:
        self._require_feature("database_table_backups")
        return self.call("db_backup_delete", backup_id=backup_id)
