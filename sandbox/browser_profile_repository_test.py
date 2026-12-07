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
from browser_profile_repository import (
    BrowserProfileRepositoryError,
    GitHubBrowserProfileRepository,
)
from browser_profile_store import generate_key

DUMMY_TOKEN = "dummy-profile-repository-token"
STORE = {"branches": {"main": "main-commit"}, "files": {}}


def git_blob_sha(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


class MockGitHubApi(BaseHTTPRequestHandler):
    def _json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _auth_ok(self) -> bool:
        return self.headers.get("Authorization") == f"Bearer {DUMMY_TOKEN}"

    def _prefix(self) -> str:
        return "/repos/test-owner/test-repo/"

    def do_GET(self) -> None:
        if not self._auth_ok():
            self._json(401, {"message": "bad credentials"})
            return
        parsed = urlsplit(self.path)
        if not parsed.path.startswith(self._prefix()):
            self._json(404, {"message": "route not found"})
            return
        route = parsed.path[len(self._prefix()):]
        if route.startswith("git/ref/heads/"):
            branch = route[len("git/ref/heads/"):]
            sha = STORE["branches"].get(branch)
            if sha is None:
                self._json(404, {"message": "branch not found"})
            else:
                self._json(200, {"ref": f"refs/heads/{branch}", "object": {"sha": sha}})
            return
        if route == "contents/profile.enc.json":
            branch = parse_qs(parsed.query).get("ref", [""])[0]
            stored = STORE["files"].get(branch)
            if stored is None:
                self._json(404, {"message": "profile file not found"})
            else:
                self._json(200, {
                    "encoding": "base64",
                    "content": base64.b64encode(stored["data"]).decode("ascii"),
                    "sha": stored["sha"],
                })
            return
        self._json(404, {"message": "unknown GET route"})

    def do_POST(self) -> None:
        if not self._auth_ok():
            self._json(401, {"message": "bad credentials"})
            return
        parsed = urlsplit(self.path)
        if not parsed.path.startswith(self._prefix()) or parsed.path[len(self._prefix()):] != "git/refs":
            self._json(404, {"message": "unknown POST route"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        ref = payload.get("ref", "")
        branch = ref.removeprefix("refs/heads/")
        if branch in STORE["branches"]:
            self._json(422, {"message": "reference already exists"})
            return
        STORE["branches"][branch] = payload["sha"]
        self._json(201, {"ref": ref, "object": {"sha": payload["sha"]}})

    def do_PUT(self) -> None:
        if not self._auth_ok():
            self._json(401, {"message": "bad credentials"})
            return
        parsed = urlsplit(self.path)
        if not parsed.path.startswith(self._prefix()) or parsed.path[len(self._prefix()):] != "contents/profile.enc.json":
            self._json(404, {"message": "unknown PUT route"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        branch = payload.get("branch", "")
        if branch not in STORE["branches"]:
            self._json(404, {"message": "branch not found"})
            return
        current = STORE["files"].get(branch)
        if current is None and "sha" in payload:
            self._json(422, {"message": "file missing"})
            return
        if current is not None and payload.get("sha") != current["sha"]:
            self._json(409, {"message": "stale sha"})
            return
        raw = base64.b64decode(payload["content"], validate=True)
        sha = git_blob_sha(raw)
        STORE["files"][branch] = {"data": raw, "sha": sha}
        self._json(201 if current is None else 200, {
            "content": {"path": "profile.enc.json", "sha": sha},
            "commit": {"sha": "mock-commit-" + sha[:16]},
        })

    def log_message(self, format: str, *args) -> None:
        pass


def make_state(cookie_value: str) -> bytes:
    return json.dumps({
        "cookies": [{
            "name": "session",
            "value": cookie_value,
            "domain": "mock.example",
            "path": "/",
            "expires": -1,
            "httpOnly": True,
            "secure": True,
            "sameSite": "Lax",
        }],
        "origins": [],
    }, separators=(",", ":")).encode("utf-8")


def main() -> int:
    STORE["branches"] = {"main": "main-commit"}
    STORE["files"] = {}

    server = ThreadingHTTPServer(("127.0.0.1", 0), MockGitHubApi)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    api_base = f"http://127.0.0.1:{server.server_port}"

    try:
        key = generate_key()
        owner_a = GitHubBrowserProfileRepository(
            repository="test-owner/test-repo",
            token=DUMMY_TOKEN,
            api_base=api_base,
            timeout_seconds=5,
            allow_http_loopback_for_tests=True,
        )
        profile_id = "account-a"
        branch = owner_a.branch_for(profile_id)

        with tempfile.TemporaryDirectory(prefix="browser-profile-repo-test-") as temp:
            root = Path(temp)
            source_a = root / "state-a.json"
            restored_a = root / "restored-a.json"
            source_a.write_bytes(make_state("dummy-cookie-first"))

            # A missing profile is an explicit snapshot (None) and can be created.
            if owner_a.load_profile(profile_id, restored_a, encoded_key=key) is not None:
                raise RuntimeError("The mock profile should not exist before the first save.")
            commit_a = owner_a.save_profile(profile_id, source_a, encoded_key=key)
            if not commit_a or branch not in STORE["branches"]:
                raise RuntimeError("The encrypted profile branch or first commit was not created.")

            raw_envelope = STORE["files"][branch]["data"]
            if b"dummy-cookie-first" in raw_envelope:
                raise RuntimeError("Plaintext cookie value was stored in the mock GitHub branch.")
            if owner_a.load_profile(profile_id, restored_a, encoded_key=key) is None:
                raise RuntimeError("Created browser profile could not be loaded.")
            if restored_a.read_bytes() != source_a.read_bytes():
                raise RuntimeError("Encrypted repository round-trip changed the storage-state bytes.")

            # Two independent runs load the same blob SHA. After A updates, B must be refused.
            owner_b = GitHubBrowserProfileRepository(
                repository="test-owner/test-repo",
                token=DUMMY_TOKEN,
                api_base=api_base,
                timeout_seconds=5,
                allow_http_loopback_for_tests=True,
            )
            state_a = root / "update-a.json"
            state_b = root / "update-b.json"
            restored_b = root / "restored-b.json"
            owner_a.load_profile(profile_id, restored_a, encoded_key=key)
            owner_b.load_profile(profile_id, restored_b, encoded_key=key)

            state_a.write_bytes(make_state("dummy-cookie-updated-by-a"))
            commit_b = owner_a.save_profile(profile_id, state_a, encoded_key=key)
            if commit_b == commit_a:
                raise RuntimeError("Updating a profile did not create a new commit.")

            state_b.write_bytes(make_state("stale-cookie-from-b"))
            conflict_rejected = False
            try:
                owner_b.save_profile(profile_id, state_b, encoded_key=key)
            except BrowserProfileRepositoryError as exc:
                conflict_rejected = "Concurrent update detected" in str(exc)
            if not conflict_rejected:
                raise RuntimeError("A stale profile write was not rejected.")

            final_loader = GitHubBrowserProfileRepository(
                repository="test-owner/test-repo",
                token=DUMMY_TOKEN,
                api_base=api_base,
                timeout_seconds=5,
                allow_http_loopback_for_tests=True,
            )
            final_path = root / "final.json"
            final_loader.load_profile(profile_id, final_path, encoded_key=key)
            final_value = json.loads(final_path.read_text(encoding="utf-8"))["cookies"][0]["value"]
            if final_value != "dummy-cookie-updated-by-a":
                raise RuntimeError("The concurrent writer overwrote the latest encrypted profile.")

            wrong_key_rejected = False
            wrong_loader = GitHubBrowserProfileRepository(
                repository="test-owner/test-repo",
                token=DUMMY_TOKEN,
                api_base=api_base,
                timeout_seconds=5,
                allow_http_loopback_for_tests=True,
            )
            try:
                wrong_loader.load_profile(profile_id, root / "wrong.json", encoded_key=generate_key())
            except BrowserProfileRepositoryError:
                wrong_key_rejected = True
            if not wrong_key_rejected:
                raise RuntimeError("The encrypted profile accepted a wrong key.")

        result = {
            "status": "success",
            "per_profile_branch_created": True,
            "encrypted_profile_uploaded_and_downloaded": True,
            "profile_updated_using_contents_api": True,
            "plaintext_cookie_absent_from_repository": True,
            "stale_concurrent_write_rejected": conflict_rejected,
            "latest_writer_value_preserved": final_value == "dummy-cookie-updated-by-a",
            "wrong_key_rejected": wrong_key_rejected,
            "mock_github_api_only": True,
            "real_github_token_used": False,
            "real_profile_secret_used": False,
        }
        output = Path(os.environ["CLOUD_TASK_ARTIFACTS"]) / "browser-profile-repository-test.json"
        output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print("BROWSER_PROFILE_REPOSITORY_TEST=SUCCESS")
        print(json.dumps(result, ensure_ascii=False, indent=2))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
