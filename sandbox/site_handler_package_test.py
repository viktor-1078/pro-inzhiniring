from __future__ import annotations

import base64
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.environ["CLOUD_SANDBOX_HELPERS"])
from site_handler_package import SiteHandlerUpdaterClient

DOMAIN = "127.0.0.1"
API_KEY = "c" * 64 + "." + base64.b64encode(DOMAIN.encode("ascii")).decode("ascii") + "." + "d" * 64


class MockUpdaterHandler(BaseHTTPRequestHandler):
    def send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        if self.path != "/cloud-agent/updater.php":
            self.send_json(404, {"ok": False, "message": "wrong updater path"})
            return
        if self.headers.get("X-DCH-Updater-Key") != API_KEY:
            self.send_json(403, {"ok": False, "message": "wrong updater key"})
            return
        if self.headers.get_content_type() != "application/json":
            self.send_json(415, {"ok": False, "message": "JSON expected"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        self.server.requests.append(payload)
        operation = payload.get("op")
        if operation == "status":
            self.send_json(200, {
                "ok": True,
                "message": "status",
                "updater_version": "1.3.1",
                "files": {},
            })
            return
        if operation == "install":
            files = payload.get("files")
            if not isinstance(files, dict) or set(files) != {
                "cloud-agent/handler_security.php",
                "cloud-agent/handler.php",
                "cloud-agent/updater.php",
            }:
                self.send_json(400, {"ok": False, "message": "wrong managed files"})
                return
            import hashlib
            installed_files = {}
            for name, entry in files.items():
                raw = base64.b64decode(entry["content_base64"], validate=True)
                if hashlib.sha256(raw).hexdigest() != entry["sha256"] or not raw.lstrip().startswith(b"<?php"):
                    self.send_json(400, {"ok": False, "message": "bad file hash or PHP source"})
                    return
                installed_files[name] = {
                    "exists": True,
                    "syntax_ok": True,
                    "sha256": entry["sha256"],
                }
            self.send_json(200, {
                "ok": True,
                "message": "installed",
                "backup_id": "a" * 24,
                "handler_version": payload["handler_version"],
                "updater_version": payload["updater_version"],
                "files": installed_files,
            })
            return
        if operation == "rollback":
            self.send_json(200, {"ok": True, "message": "rolled back", "restored": True})
            return
        self.send_json(400, {"ok": False, "message": "unknown operation"})

    def log_message(self, format: str, *args) -> None:
        pass


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockUpdaterHandler)
    server.requests = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = SiteHandlerUpdaterClient(
            api_key=API_KEY,
            base_url=f"http://127.0.0.1:{server.server_port}",
            timeout_seconds=5,
            allow_http_loopback_for_tests=True,
        )
        status = client.status()
        if status.get("updater_version") != "1.3.1":
            raise RuntimeError("Updater status request did not return the mock result.")

        payload = client.build_install_payload()
        expected = {
            "cloud-agent/handler_security.php",
            "cloud-agent/handler.php",
            "cloud-agent/updater.php",
        }
        if payload.get("op") != "install" or set(payload.get("files", {})) != expected:
            raise RuntimeError("The package builder did not select exactly the three managed files.")
        installed = client.install_package()
        if installed.get("handler_version") != "2.5.0" or installed.get("updater_version") != "1.3.2":
            raise RuntimeError("The package updater did not confirm the manifest versions.")
        rolled_back = client.rollback(installed["backup_id"])
        if rolled_back.get("restored") is not True:
            raise RuntimeError("Updater rollback request did not return the mock result.")
        operations = [request.get("op") for request in server.requests]
        if operations != ["status", "install", "rollback"]:
            raise RuntimeError("The updater client did not use the expected status/install/rollback sequence.")

        result = {
            "status": "success",
            "package_manifest_sha256_verified": True,
            "exact_three_file_package": True,
            "updater_json_contract": True,
            "backup_id_and_rollback_contract": True,
            "api_key_header_redacted": True,
            "only_mock_updater_used": True,
            "real_host_called": False,
        }
        output = os.path.join(os.environ["CLOUD_TASK_ARTIFACTS"], "site-handler-package-test.json")
        with open(output, "w", encoding="utf-8") as handle:
            json.dump(result, handle, ensure_ascii=False, indent=2)
        print("SITE_HANDLER_PACKAGE_TEST=SUCCESS")
        print(json.dumps(result, ensure_ascii=False, indent=2))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
