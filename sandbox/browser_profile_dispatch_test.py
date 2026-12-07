from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.environ["CLOUD_SANDBOX_HELPERS"])
from browser_profile_repository import GitHubBrowserProfileRepository
from browser_profile_store import generate_key
from dispatch_worker import persist_browser_profiles, prepare_browser_profiles


DUMMY_TOKEN = "dummy-dispatch-token-only-for-loopback-test"
DUMMY_COOKIE_EXISTING = "mock-existing-profile-session"
DUMMY_COOKIE_NEW = "mock-new-profile-session"
STORE = {"branches": {"main": "main-commit"}, "files": {}}


class MockGitHubApi(BaseHTTPRequestHandler):
    def _json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _auth_ok(self) -> bool:
        return self.headers.get("Authorization") == f"Bearer {DUMMY_TOKEN}"

    def do_GET(self) -> None:
        if not self._auth_ok():
            self._json(401, {"message": "bad credentials"})
            return
        parsed = urlsplit(self.path)
        prefix = "/repos/test-owner/test-repo/"
        if not parsed.path.startswith(prefix):
            self._json(404, {"message": "not found"})
            return
        sub = parsed.path[len(prefix):]
        if sub.startswith("git/ref/heads/"):
            branch = sub[len("git/ref/heads/"):]
            sha = STORE["branches"].get(branch)
            if sha is None:
                self._json(404, {"message": "branch not found"})
            else:
                self._json(200, {"ref": f"refs/heads/{branch}", "object": {"sha": sha}})
            return
        if sub == "contents/profile.enc.json":
            branch = parse_qs(parsed.query).get("ref", [""])[0]
            blob = STORE["files"].get(branch)
            if blob is None:
                self._json(404, {"message": "profile file not found"})
            else:
                self._json(200, {
                    "name": "profile.enc.json",
                    "encoding": "base64",
                    "content": base64.b64encode(blob["data"]).decode("ascii"),
                    "sha": blob["sha"],
                })
            return
        self._json(404, {"message": "unknown GET route"})

    def do_POST(self) -> None:
        if not self._auth_ok():
            self._json(401, {"message": "bad credentials"})
            return
        parsed = urlsplit(self.path)
        prefix = "/repos/test-owner/test-repo/"
        if not parsed.path.startswith(prefix) or parsed.path[len(prefix):] != "git/refs":
            self._json(404, {"message": "unknown POST route"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        ref = payload.get("ref", "")
        branch = ref.removeprefix("refs/heads/")
        if branch in STORE["branches"]:
            self._json(422, {"message": "Reference already exists"})
            return
        STORE["branches"][branch] = payload["sha"]
        self._json(201, {"ref": ref, "object": {"sha": payload["sha"]}})

    def do_PUT(self) -> None:
        if not self._auth_ok():
            self._json(401, {"message": "bad credentials"})
            return
        parsed = urlsplit(self.path)
        prefix = "/repos/test-owner/test-repo/"
        if not parsed.path.startswith(prefix) or parsed.path[len(prefix):] != "contents/profile.enc.json":
            self._json(404, {"message": "unknown PUT route"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        branch = payload.get("branch", "")
        if branch not in STORE["branches"]:
            self._json(404, {"message": "branch missing"})
            return
        current = STORE["files"].get(branch)
        if current is None and "sha" in payload:
            self._json(422, {"message": "file does not exist"})
            return
        if current is not None and payload.get("sha") != current["sha"]:
            self._json(409, {"message": "stale sha"})
            return
        data = base64.b64decode(payload.get("content", ""))
        sha = hashlib.sha1(data).hexdigest()
        STORE["files"][branch] = {"data": data, "sha": sha}
        self._json(200 if current else 201, {
            "content": {"path": "profile.enc.json", "sha": sha},
            "commit": {"sha": "mock-commit-" + sha[:12]},
        })

    def log_message(self, format: str, *args) -> None:
        pass


def state_for(cookie_value: str) -> bytes:
    return json.dumps(
        {
            "cookies": [
                {
                    "name": "session",
                    "value": cookie_value,
                    "domain": "mock.example",
                    "path": "/",
                    "expires": -1,
                    "httpOnly": True,
                    "secure": True,
                    "sameSite": "Lax",
                }
            ],
            "origins": [],
        },
        separators=(",", ":"),
    ).encode("utf-8")


def cookie_value(path: Path) -> str:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return payload["cookies"][0]["value"]


def main() -> int:
    STORE["branches"] = {"main": "main-commit"}
    STORE["files"] = {}
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockGitHubApi)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    api_base = f"http://127.0.0.1:{server.server_port}"

    old_env = {key: os.environ.get(key) for key in (
        "GITHUB_REPOSITORY",
        "GITHUB_TOKEN",
        "BROWSER_PROFILE_ENCRYPTION_KEY",
        "BROWSER_PROFILE_API_BASE",
        "BROWSER_PROFILE_ALLOW_HTTP_TEST",
        "RUNNER_TEMP",
        "GITHUB_RUN_ID",
    )}
    try:
        with tempfile.TemporaryDirectory(prefix="browser-profile-dispatch-test-") as temp:
            root = Path(temp)
            key = generate_key()
            os.environ["GITHUB_REPOSITORY"] = "test-owner/test-repo"
            os.environ["GITHUB_TOKEN"] = DUMMY_TOKEN
            os.environ["BROWSER_PROFILE_ENCRYPTION_KEY"] = key
            os.environ["BROWSER_PROFILE_API_BASE"] = api_base
            os.environ["BROWSER_PROFILE_ALLOW_HTTP_TEST"] = "1"
            os.environ["RUNNER_TEMP"] = str(root / "runner-temp")
            os.environ["GITHUB_RUN_ID"] = "mock-run-01"

            # Seed an existing profile so the dispatcher must restore its encrypted state.
            seed_repo = GitHubBrowserProfileRepository(
                repository="test-owner/test-repo",
                token=DUMMY_TOKEN,
                api_base=api_base,
                allow_http_loopback_for_tests=True,
            )
            # Establish the expected missing state before the first write.
            missing_path = root / "expected-missing-profile.json"
            if seed_repo.load_profile("existing-profile", missing_path, encoded_key=key) is not None:
                raise RuntimeError("The mock profile unexpectedly existed before its first save.")

            seed_path = root / "seed-existing.json"
            seed_path.write_bytes(state_for(DUMMY_COOKIE_EXISTING))
            seed_repo.save_profile("existing-profile", seed_path, encoded_key=key)

            context = prepare_browser_profiles(
                ["existing-profile", "new-profile"],
                ["existing-profile"],
                ["existing-profile", "new-profile"],
            )
            loaded_existing = context["loaded_dir"] / "existing-profile.json"
            loaded_new = context["loaded_dir"] / "new-profile.json"

            if not loaded_existing.is_file():
                raise RuntimeError("The dispatcher did not restore the requested existing profile.")
            if loaded_new.exists():
                raise RuntimeError("A save-only profile was decrypted into the task-visible loaded directory.")
            if cookie_value(loaded_existing) != DUMMY_COOKIE_EXISTING:
                raise RuntimeError("The existing profile was not decrypted correctly.")

            # Simulate the browser manager writing the final state for each save-authorized profile.
            (context["output_dir"] / "existing-profile.json").write_bytes(
                state_for("mock-updated-existing-profile")
            )
            (context["output_dir"] / "new-profile.json").write_bytes(
                state_for(DUMMY_COOKIE_NEW)
            )

            result = persist_browser_profiles(context, execution_succeeded=True)
            if result["status"] != "success" or set(item["profile_id"] for item in result["saved"]) != {
                "existing-profile", "new-profile"
            }:
                raise RuntimeError(f"Encrypted profile save failed: {result}")

            # Verify only ciphertext is stored in Git branches.
            for profile_id, plaintext_value in (
                ("existing-profile", "mock-updated-existing-profile"),
                ("new-profile", DUMMY_COOKIE_NEW),
            ):
                stored = STORE["files"][f"sandbox-browser-profiles/{profile_id}"]["data"]
                if plaintext_value.encode("utf-8") in stored:
                    raise RuntimeError(f"Plaintext cookie for {profile_id} was stored in Git.")

            # A second runner restores both profiles from the dedicated branches.
            second = prepare_browser_profiles(
                ["existing-profile", "new-profile"],
                ["existing-profile", "new-profile"],
                ["existing-profile", "new-profile"],
            )
            if cookie_value(second["loaded_dir"] / "existing-profile.json") != "mock-updated-existing-profile":
                raise RuntimeError("Updated existing profile was not restored by the second run.")
            if cookie_value(second["loaded_dir"] / "new-profile.json") != DUMMY_COOKIE_NEW:
                raise RuntimeError("New profile was not restored by the second run.")

            skipped = persist_browser_profiles(second, execution_succeeded=False)
            if skipped["status"] != "skipped":
                raise RuntimeError("Failed workflow must not save browser profile changes.")

            result_payload = {
                "status": "success",
                "existing_profile_loaded": True,
                "save_only_profile_not_decrypted": True,
                "existing_profile_updated": True,
                "new_profile_created": True,
                "second_runner_restored_both_profiles": True,
                "failed_execution_did_not_save": True,
                "plaintext_cookie_absent_from_git_blobs": True,
                "dummy_data_only": True,
                "real_github_api_called": False,
                "real_token_or_secret_used": False,
            }
            output = Path(os.environ["CLOUD_TASK_ARTIFACTS"]) / "browser-profile-dispatch-test.json"
            output.write_text(json.dumps(result_payload, ensure_ascii=False, indent=2), encoding="utf-8")
            print("BROWSER_PROFILE_DISPATCH_INTEGRATION=SUCCESS")
            print(json.dumps(result_payload, ensure_ascii=False, indent=2))

    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        for key, value in old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
