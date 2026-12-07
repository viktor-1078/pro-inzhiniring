from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any

from site_handler import SiteHandlerError, _redact, domain_from_api_key


MANAGED_FILES = (
    "cloud-agent/handler_security.php",
    "cloud-agent/handler.php",
    "cloud-agent/updater.php",
)
MAX_PACKAGE_FILE_BYTES = 8 * 1024 * 1024
MAX_UPDATER_BODY_BYTES = 16 * 1024 * 1024
BACKUP_ID_PATTERN = re.compile(r"^[a-f0-9]{24}$")


class SiteHandlerUpdaterClient:
    """Authenticated client for the site's standalone /cloud-agent/updater.php."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str | None = None,
        timeout_seconds: int = 90,
        max_response_bytes: int = 2 * 1024 * 1024,
        allow_http_loopback_for_tests: bool = False,
    ) -> None:
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("A non-empty per-site API key is required.")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 300:
            raise ValueError("timeout_seconds must be an integer from 1 to 300.")
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or not 1 <= max_response_bytes <= 16 * 1024 * 1024:
            raise ValueError("max_response_bytes is outside the permitted range.")

        self.domain = domain_from_api_key(api_key)
        self._api_key = api_key.strip()
        origin = base_url.strip() if isinstance(base_url, str) and base_url.strip() else f"https://{self.domain}"
        parsed = urllib.parse.urlsplit(origin)
        if not parsed.scheme or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("base_url must be an absolute site origin without credentials, path, query or fragment.")
        if parsed.path not in ("", "/") or parsed.hostname.lower() != self.domain:
            raise ValueError("base_url must be the exact origin encoded in the API key.")
        loopback = parsed.hostname.lower() in {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme != "https" and not (
            allow_http_loopback_for_tests and parsed.scheme == "http" and loopback
        ):
            raise ValueError("The updater must use HTTPS. HTTP is allowed only for loopback tests.")

        self.endpoint = origin.rstrip("/") + "/cloud-agent/updater.php"
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes

    @classmethod
    def from_environment(cls) -> "SiteHandlerUpdaterClient":
        api_key = os.environ.get("SITE_HANDLER_API_KEY", "")
        base_url = os.environ.get("SITE_HANDLER_BASE_URL") or None
        return cls(api_key=api_key, base_url=base_url)

    def _post_json(self, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_UPDATER_BODY_BYTES:
            raise ValueError("Updater request exceeds the handler's 16 MiB body limit.")
        request = urllib.request.Request(
            self.endpoint,
            data=body,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "Accept": "application/json",
                "X-DCH-Updater-Key": self._api_key,
                "Cache-Control": "no-store",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                raw = response.read(self.max_response_bytes + 1)
                status = int(response.status)
        except urllib.error.HTTPError as exc:
            raw = exc.read(self.max_response_bytes + 1)
            status = int(exc.code)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise SiteHandlerError(
                "Could not reach the site's authenticated updater endpoint; the hosting key was redacted."
            ) from None

        if len(raw) > self.max_response_bytes:
            raise SiteHandlerError("The updater response exceeded the configured response limit.", http_status=status)
        try:
            result = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise SiteHandlerError(
                "The updater returned a non-JSON response.",
                http_status=status,
                payload={"body": "[non-json response]"},
            ) from None
        if not isinstance(result, dict):
            raise SiteHandlerError("The updater returned an invalid response object.", http_status=status)
        safe_result = _redact(result, self._api_key)
        if status < 200 or status >= 300 or safe_result.get("ok") is not True:
            message = safe_result.get("message")
            if not isinstance(message, str) or not message:
                message = f"Updater request failed with HTTP {status}."
            raise SiteHandlerError(message, http_status=status, payload=safe_result)
        return safe_result

    def status(self) -> dict[str, Any]:
        """Read the three installed PHP files' versions, hashes and syntax status."""
        return self._post_json({"op": "status"})

    @staticmethod
    def build_install_payload(package_root: str | Path | None = None) -> dict[str, Any]:
        """Load the repository package and verify every SHA-256 before building an install request."""
        root = Path(package_root) if package_root is not None else Path(__file__).resolve().parents[1] / "site-handler"
        root = root.resolve()
        manifest_path = root / "manifest.json"
        if not manifest_path.is_file() or manifest_path.is_symlink():
            raise FileNotFoundError("site-handler/manifest.json was not found or is a symbolic link.")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("The site handler package manifest is not valid UTF-8 JSON.") from None
        if not isinstance(manifest, dict) or manifest.get("schema") != "dch-site-handler-package/v3":
            raise ValueError("Unsupported site handler package manifest schema.")
        handler_version = manifest.get("handler_version")
        updater_version = manifest.get("updater_version")
        entries = manifest.get("files")
        if not isinstance(handler_version, str) or not isinstance(updater_version, str) or not isinstance(entries, dict):
            raise ValueError("The site handler package manifest is missing version or file data.")
        if set(entries) != set(MANAGED_FILES):
            raise ValueError("The package must contain exactly the three managed Cloud Agent PHP files.")

        files: dict[str, dict[str, str]] = {}
        for target in MANAGED_FILES:
            entry = entries.get(target)
            if not isinstance(entry, dict):
                raise ValueError(f"Package entry is missing: {target}")
            relative = entry.get("path")
            expected_hash = entry.get("sha256")
            if not isinstance(relative, str) or not isinstance(expected_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_hash):
                raise ValueError(f"Package entry metadata is invalid: {target}")
            posix = PurePosixPath(relative)
            if posix.is_absolute() or not posix.parts or any(part in {"", ".", ".."} for part in posix.parts):
                raise ValueError(f"Package source path is unsafe: {relative}")
            candidate = root
            for part in posix.parts:
                candidate = candidate / part
                if candidate.is_symlink():
                    raise ValueError(f"Package source path contains a symbolic link: {relative}")
            source = candidate.resolve()
            if os.path.commonpath([str(root), str(source)]) != str(root) or not source.is_file():
                raise ValueError(f"Package source file is missing or outside site-handler/: {relative}")
            # Windows Git checkouts may otherwise convert LF to CRLF. The package manifest
            # hashes the canonical LF Git blob, so normalize line endings before verification
            # and before sending the source to the hosting updater.
            raw = source.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
            if not raw or len(raw) > MAX_PACKAGE_FILE_BYTES:
                raise ValueError(f"Package file size is invalid: {target}")
            actual_hash = hashlib.sha256(raw).hexdigest()
            if actual_hash != expected_hash:
                raise ValueError(f"SHA-256 mismatch for {target}. The package was not installed.")
            if not raw.lstrip().startswith(b"<?php"):
                raise ValueError(f"Package file is not a PHP source file: {target}")
            files[target] = {
                "content_base64": base64.b64encode(raw).decode("ascii"),
                "sha256": actual_hash,
            }

        return {
            "op": "install",
            "handler_version": handler_version,
            "updater_version": updater_version,
            "files": files,
        }

    def install_package(self, package_root: str | Path | None = None) -> dict[str, Any]:
        """Install the repository-managed PHP package; the hosting updater validates syntax and backs up first."""
        payload = self.build_install_payload(package_root)
        result = self._post_json(payload)
        if result.get("handler_version") != payload["handler_version"] or result.get("updater_version") != payload["updater_version"]:
            raise SiteHandlerError("The updater installed a package version different from the repository manifest.", payload=result)
        installed_files = result.get("files")
        if not isinstance(installed_files, dict):
            raise SiteHandlerError("The updater did not return installed-file verification details.", payload=result)
        for target, expected in payload["files"].items():
            actual = installed_files.get(target)
            if (
                not isinstance(actual, dict)
                or actual.get("exists") is not True
                or actual.get("syntax_ok") is not True
                or actual.get("sha256") != expected["sha256"]
            ):
                raise SiteHandlerError(
                    f"The hosting updater did not confirm the expected PHP file/hash/syntax for {target}.",
                    payload=result,
                )
        return result

    def rollback(self, backup_id: str) -> dict[str, Any]:
        """Restore the immediately previous handler package using its updater backup ID."""
        if not isinstance(backup_id, str) or not BACKUP_ID_PATTERN.fullmatch(backup_id):
            raise ValueError("backup_id must be a 24-character lowercase hexadecimal updater backup ID.")
        return self._post_json({"op": "rollback", "backup_id": backup_id})
