from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, os.environ["CLOUD_SANDBOX_HELPERS"])
from site_handler import (
    SiteFileNotFoundError,
    SiteFilesApiClient,
    SiteHandlerClient,
    SiteHandlerError,
    SiteUploadInterruptedError,
    domain_from_api_key,
)


TEST_DOMAIN = "127.0.0.1"
DUMMY_KEY = "a" * 64 + "." + base64.b64encode(TEST_DOMAIN.encode("ascii")).decode("ascii") + "." + "b" * 64


def json_response(handler: BaseHTTPRequestHandler, status: int, payload: dict) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


class MockPhpSiteFilesHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        if self.path != "/cloud-agent/handler.php":
            json_response(self, 404, {"ok": False, "message": "route_not_found"})
            return

        if self.headers.get("X-Api-Key") != DUMMY_KEY:
            json_response(self, 403, {"ok": False, "message": "bad_api_key"})
            return
        if self.headers.get_content_type() != "application/x-www-form-urlencoded":
            json_response(self, 415, {"ok": False, "message": "form_urlencoded_required"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            form = urllib.parse.parse_qs(raw.decode("ascii"), keep_blank_values=True, strict_parsing=True)
        except (UnicodeDecodeError, ValueError):
            json_response(self, 400, {"ok": False, "message": "invalid_form"})
            return

        action = form.get("dch_action", [])
        encoded_payload = form.get("payload", [])

        if action == ["handler_capabilities_v2"] and not encoded_payload:
            self.server.legacy_received.append({"route": "handler_capabilities_v2", "path": self.path})
            json_response(self, 200, {
                "ok": True,
                "message": "handler capabilities",
                "capabilities": {
                    "handler": {"name": "DCH Site Handler", "version": "2.4.1", "api_versions": [1, 2]},
                    "execution": {"proc_open": True, "exec": True, "php_binary": "php", "run_timeout_seconds": 30},
                },
            })
            return

        if not action and not encoded_payload and form.get("run") == ["1"] and len(form.get("code", [])) == 1:
            wrapper = form["code"][0]
            match = re.search(r"const FILE_PATH = '([^']+)';", wrapper)
            if not match or not match.group(1).startswith("_sandbox/cloud-sandbox-") or not match.group(1).endswith(".php"):
                json_response(self, 400, {"ok": False, "message": "invalid_php_runner_wrapper"})
                return
            if "const FILE_CONTENT = <<<'" not in wrapper or "echo \"PHP_RUN_OK\";" not in wrapper:
                json_response(self, 400, {"ok": False, "message": "invalid_php_content"})
                return
            self.server.php_runs.append({"path": match.group(1), "wrapper": wrapper, "run": form["run"][0]})
            json_response(self, 200, {
                "ok": True,
                "message": "PHP script executed",
                "execution": {
                    "executed": True, "success": True, "timed_out": False,
                    "exit_code": 0, "stdout": "PHP_RUN_OK", "stderr": "",
                    "stdout_truncated": False, "stderr_truncated": False,
                },
                "path": match.group(1),
            })
            return

        if action != ["site_files_v1"] or len(encoded_payload) != 1:
            json_response(self, 400, {"ok": False, "message": "invalid_site_files_envelope"})
            return
        try:
            payload = json.loads(encoded_payload[0])
        except json.JSONDecodeError:
            json_response(self, 400, {"ok": False, "message": "invalid_payload_json"})
            return
        if not isinstance(payload, dict) or not isinstance(payload.get("op"), str):
            json_response(self, 400, {"ok": False, "message": "invalid_payload_object"})
            return

        op = payload["op"]
        self.server.received.append({
            "path": self.path,
            "content_type": self.headers.get("Content-Type", ""),
            "action": action[0],
            "payload": payload,
        })

        if op == "mock_error":
            json_response(self, 400, {
                "ok": False,
                "error_code": "mock_error",
                "message": "Mock echoed the supplied API key: " + DUMMY_KEY,
            })
            return

        if op == "capabilities":
            json_response(self, 200, {
                "ok": True,
                "message": "capabilities",
                "site_files_api": 1,
                "site_files_api_version": 2,
                "handler_version": "2.4.1",
                "fs": {
                    "handler_version": "2.4.1",
                    "api_version": 2,
                    "features": {
                        "pagination": True,
                        "resumable_upload": True,
                        "sha256": True,
                        "database": False,
                    },
                    "limits": {
                        "list_page_max": 1000,
                        "read_write_chunk_bytes": 1024 * 1024,
                        "upload_chunk_bytes": 1024 * 1024,
                    },
                },
            })
            return

        if op == "ping":
            json_response(self, 200, {"ok": True, "message": "ping", "fs": {"version": 2}})
            return

        if op == "list":
            if payload.get("path") == "../secret":
                json_response(self, 400, {
                    "ok": False,
                    "error_code": "site_files_operation_rejected",
                    "message": "path rejected",
                })
                return
            json_response(self, 200, {
                "ok": True, "message": "list",
                "fs": {
                    "path": payload.get("path", ""),
                    "items": [{"name": "привет.txt", "path": "привет.txt", "type": "file", "size": 6}],
                    "count": 1, "total": 1, "limit": payload.get("limit", 200),
                    "cursor": payload.get("cursor", 0), "next_cursor": None, "has_more": False,
                },
            })
            return

        if op == "stat":
            path = payload.get("path")
            if path == "missing.txt":
                json_response(self, 404, {
                    "ok": False, "error_code": "file_not_found", "operation": "stat",
                    "path": path, "message": "File not found",
                })
                return
            if path == "forbidden.txt":
                json_response(self, 403, {
                    "ok": False, "error_code": "site_files_operation_rejected",
                    "message": "Access denied",
                })
                return
            item = self.server.files.get(path, b"")
            json_response(self, 200, {
                "ok": True, "message": "stat",
                "fs": {"path": path, "type": "file", "size": len(item), "modified": 1},
            })
            return

        if op == "hash":
            path = payload.get("path")
            if path not in self.server.files:
                json_response(self, 404, {
                    "ok": False, "error_code": "file_not_found", "operation": "hash",
                    "path": path, "message": "File not found",
                })
                return
            data = self.server.files[path]
            json_response(self, 200, {
                "ok": True, "message": "hash",
                "fs": {"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
            })
            return

        if op == "read":
            path = payload.get("path")
            if path not in self.server.files:
                json_response(self, 404, {
                    "ok": False, "error_code": "file_not_found", "operation": "read",
                    "path": path, "message": "File not found",
                })
                return
            data = self.server.files[path]
            offset = payload.get("offset", 0)
            limit = payload.get("limit", 1024 * 1024)
            chunk = data[offset:offset + limit]
            json_response(self, 200, {
                "ok": True, "message": "read",
                "fs": {
                    "path": path, "offset": offset, "size": len(data),
                    "bytes_read": len(chunk), "eof": offset + len(chunk) >= len(data),
                    "content_base64": base64.b64encode(chunk).decode("ascii"),
                },
            })
            return

        if op == "write":
            path = payload.get("path")
            try:
                content = base64.b64decode(payload.get("content_base64", ""), validate=True)
            except Exception:
                json_response(self, 400, {"ok": False, "message": "invalid_content"})
                return
            self.server.files[path] = content
            json_response(self, 200, {
                "ok": True, "message": "write",
                "fs": {"path": path, "operation": "write", "bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()},
            })
            return

        if op == "upload_begin":
            self.server.next_upload_number += 1
            upload_id = f"{self.server.next_upload_number:032x}"
            self.server.uploads[upload_id] = {
                "path": payload["path"],
                "total_bytes": payload["total_bytes"],
                "sha256": payload["sha256"],
                "data": bytearray(),
                "overwrite": payload.get("overwrite", False),
                "expected_target_sha256": payload.get("expected_target_sha256", ""),
            }
            json_response(self, 200, {
                "ok": True, "message": "upload_begin",
                "fs": {"upload_id": upload_id, "path": payload["path"], "total_bytes": payload["total_bytes"], "next_offset": 0, "chunk_bytes": 1024 * 1024},
            })
            return

        if op == "upload_status":
            upload = self.server.uploads[payload["upload_id"]]
            json_response(self, 200, {
                "ok": True, "message": "upload_status",
                "fs": {
                    "upload_id": payload["upload_id"],
                    "received_bytes": len(upload["data"]),
                    "total_bytes": upload["total_bytes"],
                    "complete": len(upload["data"]) == upload["total_bytes"],
                    "sha256": upload["sha256"],
                },
            })
            return

        if op == "upload_chunk":
            upload = self.server.uploads[payload["upload_id"]]
            if payload["offset"] != len(upload["data"]):
                json_response(self, 400, {"ok": False, "message": "wrong_offset"})
                return
            block = base64.b64decode(payload["content_base64"], validate=True)
            if not 1 <= len(block) <= 1024 * 1024:
                json_response(self, 400, {"ok": False, "message": "invalid_chunk_size"})
                return
            upload["data"].extend(block)
            if self.server.fail_first_upload_chunk_response:
                self.server.fail_first_upload_chunk_response = False
                json_response(self, 500, {"ok": False, "message": "mock connection lost after accepting the chunk"})
                return
            json_response(self, 200, {
                "ok": True, "message": "upload_chunk",
                "fs": {"upload_id": payload["upload_id"], "received_bytes": len(upload["data"]), "total_bytes": upload["total_bytes"]},
            })
            return

        if op == "upload_commit":
            upload_id = payload["upload_id"]
            upload = self.server.uploads[upload_id]
            data = bytes(upload["data"])
            digest = hashlib.sha256(data).hexdigest()
            if len(data) != upload["total_bytes"] or digest != upload["sha256"]:
                json_response(self, 400, {"ok": False, "message": "size_or_hash_mismatch"})
                return
            self.server.files[upload["path"]] = data
            json_response(self, 200, {
                "ok": True, "message": "upload_commit",
                "fs": {"upload_id": upload_id, "path": upload["path"], "bytes": len(data), "sha256": digest, "committed": True},
            })
            return

        if op == "upload_abort":
            self.server.uploads.pop(payload["upload_id"], None)
            json_response(self, 200, {"ok": True, "message": "upload_abort", "fs": {"aborted": True}})
            return

        json_response(self, 400, {"ok": False, "message": "unknown_operation"})

    def log_message(self, format: str, *args) -> None:
        pass


def make_test_client() -> tuple[ThreadingHTTPServer, SiteFilesApiClient, threading.Thread]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockPhpSiteFilesHandler)
    server.received = []
    server.legacy_received = []
    server.php_runs = []
    server.files = {"привет.txt": "Привет".encode("utf-8")}
    server.uploads = {}
    server.next_upload_number = 0
    server.fail_first_upload_chunk_response = False
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    transport = SiteHandlerClient(
        base_url=base_url,
        api_key=DUMMY_KEY,
        timeout_seconds=5,
        allow_http_loopback_for_tests=True,
    )
    return server, SiteFilesApiClient(transport), thread


def main() -> int:
    if domain_from_api_key(DUMMY_KEY) != TEST_DOMAIN:
        raise RuntimeError("The handler key's middle Base64 segment was not decoded to the expected domain.")

    malformed_key_rejected = False
    try:
        domain_from_api_key("invalid.key.format")
    except ValueError:
        malformed_key_rejected = True
    if not malformed_key_rejected:
        raise RuntimeError("A malformed per-site key was accepted.")

    hostname_mismatch_rejected = False
    try:
        SiteHandlerClient(api_key=DUMMY_KEY, base_url="https://example.com")
    except ValueError:
        hostname_mismatch_rejected = True
    if not hostname_mismatch_rejected:
        raise RuntimeError("An endpoint hostname different from the key's domain was accepted.")

    server, api, thread = make_test_client()
    try:
        capabilities = api.capabilities()
        if capabilities.get("api_version") != 2 or not capabilities.get("features", {}).get("resumable_upload"):
            raise RuntimeError("The mock capabilities response was not parsed correctly.")
        if api.ping().get("version") != 2:
            raise RuntimeError("Site Files API ping failed.")

        host_caps = api.handler_capabilities()
        if host_caps.get("capabilities", {}).get("execution", {}).get("proc_open") is not True:
            raise RuntimeError("Handler-level PHP execution capabilities were not parsed.")
        php_result = api.execute_php('echo "PHP_RUN_OK";')
        php_execution = php_result.get("execution", {})
        if php_execution.get("success") is not True or php_execution.get("stdout") != "PHP_RUN_OK":
            raise RuntimeError("The handler PHP executor bridge did not return the mock execution result.")
        if len(server.php_runs) != 1 or server.php_runs[0]["run"] != "1":
            raise RuntimeError("The PHP executor did not submit one temporary _sandbox script with run=1.")

        listing = api.list_dir("", limit=50, cursor=0)
        if listing["items"][0]["name"] != "привет.txt":
            raise RuntimeError("UTF-8 file name was not preserved in the list response.")

        read_data = api.read_bytes("привет.txt")
        if read_data != "Привет".encode("utf-8"):
            raise RuntimeError("Chunked Base64 file read did not round-trip.")

        small = api.write_bytes("created/small.txt", b"small payload", create_parents=True)
        if small.get("bytes") != len(b"small payload"):
            raise RuntimeError("Small write operation did not return the correct length.")

        # A file larger than one server chunk is transferred using upload_begin/chunk/commit.
        large_data = (b"SiteFiles-v2\x00\xd0\x9f" * 120_000)[:1_450_123]
        source_path = Path(os.environ["CLOUD_TASK_ARTIFACTS"]) / "site-files-upload-source.bin"
        source_path.parent.mkdir(parents=True, exist_ok=True)
        source_path.write_bytes(large_data)
        uploaded = api.upload_file("backups/large.bin", source_path, create_parents=True)
        if uploaded.get("bytes") != len(large_data) or uploaded.get("sha256") != hashlib.sha256(large_data).hexdigest():
            raise RuntimeError("Resumable upload size or SHA-256 verification failed.")
        if server.files.get("backups/large.bin") != large_data:
            raise RuntimeError("The mock handler did not reconstruct the uploaded binary file.")
        ops = [item["payload"]["op"] for item in server.received]
        if ops.count("upload_chunk") != 2 or "upload_begin" not in ops or "upload_commit" not in ops:
            raise RuntimeError(f"Unexpected resumable upload operation sequence: {ops}")

        # Simulate the server accepting a chunk but returning an error before
        # the client receives confirmation. The client must retain upload_id
        # and resume from the server's confirmed offset instead of restarting.
        server.fail_first_upload_chunk_response = True
        interruption = None
        try:
            api.upload_file("backups/resumed.bin", source_path, create_parents=True)
        except SiteUploadInterruptedError as exc:
            interruption = exc
        if interruption is None:
            raise RuntimeError("The mock interrupted upload was not surfaced as resumable.")
        if interruption.received_bytes != 1024 * 1024:
            raise RuntimeError(f"Expected 1 MiB confirmed before interruption, got {interruption.received_bytes}.")

        resumed = api.resume_upload(interruption.upload_id, source_path)
        if (
            resumed.get("committed") is not True
            or resumed.get("bytes") != len(large_data)
            or resumed.get("sha256") != hashlib.sha256(large_data).hexdigest()
            or server.files.get("backups/resumed.bin") != large_data
        ):
            raise RuntimeError("Resumable upload did not reconstruct the file after the lost chunk response.")

        missing_file_error = False
        try:
            api.stat("missing.txt")
        except SiteFileNotFoundError as exc:
            missing_file_error = exc.http_status == 404 and exc.error_code == "file_not_found"
        if not missing_file_error:
            raise RuntimeError("HTTP 404 file_not_found was not surfaced as a distinct exception.")

        access_denied_not_missing = False
        try:
            api.stat("forbidden.txt")
        except SiteHandlerError as exc:
            access_denied_not_missing = not isinstance(exc, SiteFileNotFoundError) and exc.http_status == 403
        if not access_denied_not_missing:
            raise RuntimeError("An access error was incorrectly classified as a missing file.")

        error_redacted = False
        try:
            api.transport.post_json({"op": "mock_error"})
        except SiteHandlerError as exc:
            error_redacted = (
                exc.http_status == 400
                and DUMMY_KEY not in str(exc)
                and DUMMY_KEY not in json.dumps(exc.payload)
            )
        if not error_redacted:
            raise RuntimeError("The API key was not redacted from an echoed error response.")

        external_http_rejected = False
        try:
            SiteHandlerClient(api_key=DUMMY_KEY, base_url="http://example.com", allow_http_loopback_for_tests=True)
        except ValueError:
            external_http_rejected = True
        if not external_http_rejected:
            raise RuntimeError("Plain HTTP to an external hostname was not rejected.")

        # The request envelope must match the PHP handler contract, not raw JSON.
        first = server.received[0]
        if first["path"] != "/cloud-agent/handler.php":
            raise RuntimeError("The request did not use the deployed /cloud-agent/handler.php endpoint.")
        if first["action"] != "site_files_v1" or "application/x-www-form-urlencoded" not in first["content_type"]:
            raise RuntimeError("The request did not use the documented form-urlencoded Site Files API envelope.")

        result = {
            "status": "success",
            "api_key_domain_extracted": True,
            "api_key_hostname_mismatch_rejected": hostname_mismatch_rejected,
            "form_urlencoded_transport": True,
            "deployed_cloud_agent_handler_path": first["path"],
            "dch_action_site_files_v1": True,
            "json_utf8_payload_round_trip": True,
            "capabilities_first": True,
            "ping_and_list": True,
            "handler_capabilities_php_executor": True,
            "temporary_php_executor_bridge": {
                "path": server.php_runs[0]["path"],
                "run_flag": server.php_runs[0]["run"],
                "mock_execution_success": php_execution.get("success") is True,
            },
            "read_base64_round_trip": True,
            "small_atomic_write": True,
            "resumable_large_upload": {
                "bytes": len(large_data),
                "chunks": 2,
                "sha256": hashlib.sha256(large_data).hexdigest(),
            },
            "resumable_upload_after_lost_chunk_response": {
                "upload_id_retained": True,
                "confirmed_bytes_before_resume": interruption.received_bytes,
                "resumed_successfully": resumed.get("committed") is True,
            },
            "missing_file_404_distinguished": missing_file_error,
            "access_denied_not_missing": access_denied_not_missing,
            "credential_redacted_from_error": error_redacted,
            "external_plain_http_rejected": external_http_rejected,
            "mock_only": True,
            "real_site_called": False,
        }
        output = Path(os.environ["CLOUD_TASK_ARTIFACTS"]) / "site-files-api-v2-test.json"
        output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print("SITE_FILES_API_V2_TEST=SUCCESS")
        print(json.dumps(result, ensure_ascii=False, indent=2))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
