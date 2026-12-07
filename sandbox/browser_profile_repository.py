from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from browser_profile_store import (
    ProfileStateError,
    decrypt_storage_state,
    encrypt_storage_state,
)

API_VERSION = "2022-11-28"
API_BASE = "https://api.github.com"
PROFILE_BRANCH_PREFIX = "sandbox-browser-profiles"
PROFILE_FILE_NAME = "profile.enc.json"
MAX_PROFILE_BYTES = 2 * 1024 * 1024


class BrowserProfileRepositoryError(RuntimeError):
    """Raised when an encrypted browser profile cannot be loaded or saved."""


def validate_profile_id(profile_id: str) -> str:
    if (
        not isinstance(profile_id, str)
        or not profile_id
        or len(profile_id) > 80
        or profile_id in {".", ".."}
        or not all(char.isalnum() or char in "._-" for char in profile_id)
    ):
        raise ValueError("profile_id must contain 1–80 letters, digits, dot, underscore or hyphen.")
    return profile_id


class GitHubBrowserProfileRepository:
    """Encrypted profile storage: one dedicated Git branch per profile.

    A profile's Git blob SHA is snapshotted when it is loaded. Saving compares
    the current SHA with that snapshot and refuses stale writes. The GitHub
    token is used only by the host-side dispatcher; it is never passed to task
    processes. Plain storage state is encrypted before any API upload.
    """

    def __init__(
        self,
        *,
        repository: str | None = None,
        token: str | None = None,
        api_base: str = API_BASE,
        timeout_seconds: int = 30,
        allow_http_loopback_for_tests: bool = False,
    ) -> None:
        self.repository = repository or os.environ.get("GITHUB_REPOSITORY", "")
        self.token = token or os.environ.get("GITHUB_TOKEN", "")
        if not isinstance(self.repository, str) or self.repository.count("/") != 1:
            raise BrowserProfileRepositoryError("GITHUB_REPOSITORY must be owner/repository.")
        if not self.token:
            raise BrowserProfileRepositoryError("GITHUB_TOKEN is required to access encrypted browser profiles.")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 120:
            raise ValueError("timeout_seconds must be an integer from 1 to 120.")

        parsed = urllib.parse.urlsplit(api_base)
        is_loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme != "https" and not (
            allow_http_loopback_for_tests and parsed.scheme == "http" and is_loopback
        ):
            raise ValueError("GitHub API must use HTTPS; HTTP is allowed only for a loopback mock test.")
        if not parsed.hostname or parsed.query or parsed.fragment:
            raise ValueError("api_base must be an absolute URL without query or fragment.")

        self.api_base = api_base.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self._loaded_profile_shas: dict[str, str | None] = {}

    @classmethod
    def from_environment(cls) -> "GitHubBrowserProfileRepository":
        return cls()

    @staticmethod
    def branch_for(profile_id: str) -> str:
        return f"{PROFILE_BRANCH_PREFIX}/{validate_profile_id(profile_id)}"

    def _url(self, path: str) -> str:
        owner, name = self.repository.split("/", 1)
        return (
            f"{self.api_base}/repos/{urllib.parse.quote(owner, safe='')}/"
            f"{urllib.parse.quote(name, safe='')}/{path.lstrip('/')}"
        )

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        allow_not_found: bool = False,
        allow_unprocessable: bool = False,
        allow_conflict: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        data = None if payload is None else json.dumps(
            payload, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "CloudSandboxBrowserProfileRepository/1.0",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"

        request = urllib.request.Request(
            self._url(path),
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                raw = response.read(8 * 1024 * 1024 + 1)
                if len(raw) > 8 * 1024 * 1024:
                    raise BrowserProfileRepositoryError("GitHub API response exceeds the 8 MiB limit.")
                body = json.loads(raw.decode("utf-8")) if raw else {}
                if not isinstance(body, dict):
                    raise BrowserProfileRepositoryError("GitHub API returned an unexpected JSON shape.")
                return response.status, body
        except urllib.error.HTTPError as exc:
            if allow_not_found and exc.code == 404:
                return 404, {}
            if allow_unprocessable and exc.code == 422:
                return 422, {}
            if allow_conflict and exc.code == 409:
                return 409, {}
            # Never include request headers, tokens or an echoed request in errors.
            if exc.code in {409, 422}:
                raise BrowserProfileRepositoryError(
                    f"GitHub rejected a concurrent profile update (HTTP {exc.code}). "
                    "The other run's changes were not overwritten."
                ) from None
            raise BrowserProfileRepositoryError(
                f"GitHub profile API returned HTTP {exc.code}."
            ) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise BrowserProfileRepositoryError(
                f"Could not contact GitHub profile API ({type(exc).__name__})."
            ) from None

    def _branch_sha(self, branch: str) -> str | None:
        encoded = urllib.parse.quote(branch, safe="/")
        _, response = self._request("GET", f"git/ref/heads/{encoded}", allow_not_found=True)
        if not response:
            return None
        sha = response.get("object", {}).get("sha")
        if not isinstance(sha, str) or not sha:
            raise BrowserProfileRepositoryError("GitHub branch reference did not include a commit SHA.")
        return sha

    def _ensure_branch(self, branch: str) -> None:
        if self._branch_sha(branch):
            return
        _, main_ref = self._request("GET", "git/ref/heads/main", allow_not_found=True)
        main_sha = main_ref.get("object", {}).get("sha")
        if not isinstance(main_sha, str) or not main_sha:
            raise BrowserProfileRepositoryError("Could not read the main branch commit SHA.")
        ref_payload = {"ref": f"refs/heads/{branch}", "sha": main_sha}
        self._request(
            "POST",
            "git/refs",
            ref_payload,
            allow_unprocessable=True,
        )
        if not self._branch_sha(branch):
            raise BrowserProfileRepositoryError("Encrypted browser profile branch was not created.")

    def _get_profile_blob(self, branch: str) -> tuple[bytes, str] | None:
        query = urllib.parse.urlencode({"ref": branch})
        path = f"contents/{PROFILE_FILE_NAME}?{query}"
        _, response = self._request("GET", path, allow_not_found=True)
        if not response:
            return None
        if response.get("encoding") != "base64" or not isinstance(response.get("content"), str):
            raise BrowserProfileRepositoryError("Encrypted browser profile file is not returned as Base64.")
        try:
            raw = base64.b64decode("".join(response["content"].split()), validate=True)
        except (ValueError, TypeError):
            raise BrowserProfileRepositoryError("Encrypted browser profile file contains invalid Base64.") from None
        sha = response.get("sha")
        if not isinstance(sha, str) or not sha:
            raise BrowserProfileRepositoryError("Encrypted browser profile file has no Git blob SHA.")
        if not raw or len(raw) > MAX_PROFILE_BYTES:
            raise BrowserProfileRepositoryError("Encrypted browser profile file is empty or exceeds 2 MiB.")
        return raw, sha

    def snapshot_profile(self, profile_id: str) -> bool:
        """Record the current encrypted blob SHA without decrypting profile data."""
        profile_id = validate_profile_id(profile_id)
        branch = self.branch_for(profile_id)
        if not self._branch_sha(branch):
            self._loaded_profile_shas[profile_id] = None
            return False
        stored = self._get_profile_blob(branch)
        if stored is None:
            self._loaded_profile_shas[profile_id] = None
            return False
        self._loaded_profile_shas[profile_id] = stored[1]
        return True

    def load_profile(
        self,
        profile_id: str,
        destination: str | Path,
        *,
        encoded_key: str,
    ) -> Path | None:
        profile_id = validate_profile_id(profile_id)
        branch = self.branch_for(profile_id)
        if not self._branch_sha(branch):
            self._loaded_profile_shas[profile_id] = None
            return None

        stored = self._get_profile_blob(branch)
        if stored is None:
            self._loaded_profile_shas[profile_id] = None
            return None

        encrypted, blob_sha = stored
        try:
            plaintext = decrypt_storage_state(
                encrypted,
                expected_profile_id=profile_id,
                encoded_key=encoded_key,
            )
        except ProfileStateError as exc:
            raise BrowserProfileRepositoryError(
                f"Could not decrypt browser profile {profile_id!r}: {exc}"
            ) from None

        target = Path(destination).expanduser().resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".tmp")
        temporary.write_bytes(plaintext)
        temporary.replace(target)
        self._loaded_profile_shas[profile_id] = blob_sha
        return target

    def save_profile(
        self,
        profile_id: str,
        source: str | Path,
        *,
        encoded_key: str,
    ) -> str:
        profile_id = validate_profile_id(profile_id)
        if profile_id not in self._loaded_profile_shas:
            raise BrowserProfileRepositoryError(
                f"Profile {profile_id!r} must be loaded before saving; refusing an unguarded overwrite."
            )

        source_path = Path(source).expanduser().resolve()
        if not source_path.is_file():
            raise FileNotFoundError(f"Browser profile state file was not found: {source_path}")
        try:
            plaintext = source_path.read_bytes()
            if not plaintext or len(plaintext) > MAX_PROFILE_BYTES:
                raise BrowserProfileRepositoryError("Plain browser storage state is empty or exceeds 2 MiB.")
            encrypted = encrypt_storage_state(
                plaintext,
                profile_id=profile_id,
                encoded_key=encoded_key,
            )
        except ProfileStateError as exc:
            raise BrowserProfileRepositoryError(
                f"Could not encrypt browser profile {profile_id!r}: {exc}"
            ) from None

        branch = self.branch_for(profile_id)
        self._ensure_branch(branch)
        current = self._get_profile_blob(branch)
        current_sha = current[1] if current is not None else None
        expected_sha = self._loaded_profile_shas[profile_id]
        if current_sha != expected_sha:
            raise BrowserProfileRepositoryError(
                f"Profile {profile_id!r} changed after it was loaded. "
                "Concurrent update detected; refusing to overwrite the other run's changes."
            )

        payload: dict[str, Any] = {
            "message": f"Update encrypted browser profile {profile_id}",
            "content": base64.b64encode(encrypted).decode("ascii"),
            "branch": branch,
        }
        if current_sha is not None:
            payload["sha"] = current_sha

        try:
            _, result = self._request(
                "PUT",
                f"contents/{PROFILE_FILE_NAME}",
                payload,
                allow_unprocessable=True,
                allow_conflict=True,
            )
        except BrowserProfileRepositoryError:
            raise

        if not result:
            raise BrowserProfileRepositoryError(
                f"GitHub rejected the encrypted profile update for {profile_id!r}; no automatic overwrite was attempted."
            )
        new_sha = result.get("content", {}).get("sha")
        if isinstance(new_sha, str) and new_sha:
            self._loaded_profile_shas[profile_id] = new_sha
        commit_sha = result.get("commit", {}).get("sha")
        if not isinstance(commit_sha, str) or not commit_sha:
            raise BrowserProfileRepositoryError("GitHub did not return the profile update commit SHA.")
        return commit_sha
