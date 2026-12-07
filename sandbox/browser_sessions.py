from __future__ import annotations

import json
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any

from playwright.sync_api import Browser, BrowserContext, Playwright, sync_playwright


class BrowserSessionManager:
    """Manages isolated Playwright contexts and optional encrypted-vault profiles.

    When the host dispatcher supplies CLOUD_BROWSER_PROFILE_* variables, only
    the declared profile IDs may be opened. Existing state is loaded from the
    host-side temporary directory; updated state is written to the output
    directory and mirrored for a later task in the same workflow. The host
    dispatcher encrypts and persists that output after all tasks finish.
    """

    def __init__(
        self,
        *,
        channel: str = "chrome",
        headless: bool = True,
        viewport: dict[str, int] | None = None,
        launch_args: list[str] | None = None,
    ) -> None:
        self.channel = channel
        self.headless = headless
        self.viewport = viewport or {"width": 1280, "height": 800}
        self.launch_args = list(launch_args or [])
        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        self._sessions: dict[str, BrowserContext] = {}
        self._closed = False
        self._profile_ids = self._read_profile_ids("CLOUD_BROWSER_PROFILE_IDS")
        self._profile_load_ids = (
            self._read_profile_ids("CLOUD_BROWSER_PROFILE_LOAD_IDS")
            if os.environ.get("CLOUD_BROWSER_PROFILE_LOAD_IDS")
            else set(self._profile_ids)
        )
        self._profile_save_ids = (
            self._read_profile_ids("CLOUD_BROWSER_PROFILE_SAVE_IDS")
            if os.environ.get("CLOUD_BROWSER_PROFILE_SAVE_IDS")
            else set(self._profile_ids)
        )
        if not self._profile_load_ids.issubset(self._profile_ids):
            raise ValueError("CLOUD_BROWSER_PROFILE_LOAD_IDS must be a subset of CLOUD_BROWSER_PROFILE_IDS.")
        if not self._profile_save_ids.issubset(self._profile_ids):
            raise ValueError("CLOUD_BROWSER_PROFILE_SAVE_IDS must be a subset of CLOUD_BROWSER_PROFILE_IDS.")
        self._profile_input_dir = self._read_directory("CLOUD_BROWSER_PROFILE_DIR")
        self._profile_output_dir = self._read_directory("CLOUD_BROWSER_PROFILE_OUTPUT_DIR")
        self._profile_lock_dir: Path | None = self._read_directory("CLOUD_BROWSER_PROFILE_LOCK_DIR")
        if self._profile_ids:
            if self._profile_input_dir is None or self._profile_output_dir is None or self._profile_lock_dir is None:
                raise RuntimeError(
                    "The dispatcher declared browser profiles but did not provide profile input/output/lock directories."
                )
            self._profile_lock_dir.mkdir(parents=True, exist_ok=True)
        self._profile_locks: dict[str, Any] = {}

        self._playwright = sync_playwright().start()
        try:
            self._browser = self._playwright.chromium.launch(
                channel=self.channel,
                headless=self.headless,
                args=self.launch_args,
            )
        except Exception:
            self._playwright.stop()
            self._playwright = None
            raise

    @staticmethod
    def _read_profile_ids(environment_name: str) -> set[str]:
        raw = os.environ.get(environment_name, "")
        if not raw:
            return set()
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{environment_name} is not valid JSON.") from exc
        if (
            not isinstance(payload, list)
            or not all(isinstance(item, str) and item not in {".", ".."} and re.fullmatch(r"[A-Za-z0-9._-]{1,80}", item) for item in payload)
            or len(payload) != len(set(payload))
        ):
            raise ValueError(f"{environment_name} must be a unique array of valid profile IDs.")
        return set(payload)

    @staticmethod
    def _read_directory(name: str) -> Path | None:
        value = os.environ.get(name, "").strip()
        return Path(value).expanduser().resolve() if value else None

    @staticmethod
    def _validate_profile_id(profile_id: str) -> str:
        if not isinstance(profile_id, str) or profile_id in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", profile_id):
            raise ValueError("profile_id must contain 1–80 letters, digits, dot, underscore or hyphen.")
        return profile_id

    @property
    def profile_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._sessions))

    def _acquire_profile_lock(self, profile_id: str) -> None:
        if profile_id not in self._profile_ids or self._profile_lock_dir is None:
            return
        lock_path = self._profile_lock_dir / f"{profile_id}.lock"
        handle = lock_path.open("a+b")
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"0")
            handle.flush()
        deadline = time.monotonic() + 60.0
        acquired = False
        while time.monotonic() < deadline:
            try:
                handle.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError:
                time.sleep(0.1)
        if not acquired:
            handle.close()
            raise TimeoutError(
                f"Timed out waiting for browser profile {profile_id!r}; another task in this workflow may be using it."
            )
        self._profile_locks[profile_id] = handle

    def _release_profile_lock(self, profile_id: str) -> None:
        handle = self._profile_locks.pop(profile_id, None)
        if handle is None:
            return
        try:
            handle.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()

    def open(
        self,
        profile_id: str,
        *,
        storage_state: str | Path | dict[str, Any] | None = None,
        viewport: dict[str, int] | None = None,
        locale: str | None = None,
        timezone_id: str | None = None,
    ) -> BrowserContext:
        profile_id = self._validate_profile_id(profile_id)
        if self._closed or self._browser is None:
            raise RuntimeError("BrowserSessionManager is closed.")
        if profile_id in self._sessions:
            raise ValueError(f"Browser profile is already open: {profile_id}")
        if self._profile_ids and profile_id not in self._profile_ids:
            raise ValueError(
                f"Browser profile {profile_id!r} was not declared in the manifest browser_profiles array."
            )

        self._acquire_profile_lock(profile_id)
        try:
            options: dict[str, Any] = {
                "viewport": viewport or dict(self.viewport),
            }
            if storage_state is None and profile_id in self._profile_load_ids and self._profile_input_dir is not None:
                stored_state = self._profile_input_dir / f"{profile_id}.json"
                if stored_state.is_file():
                    options["storage_state"] = str(stored_state)
            elif storage_state is not None:
                if isinstance(storage_state, Path):
                    if not storage_state.is_file():
                        raise FileNotFoundError(f"Storage state does not exist: {storage_state}")
                    options["storage_state"] = str(storage_state)
                elif isinstance(storage_state, str):
                    state_path = Path(storage_state)
                    if not state_path.is_file():
                        raise FileNotFoundError(f"Storage state does not exist: {storage_state}")
                    options["storage_state"] = str(state_path)
                elif isinstance(storage_state, dict):
                    options["storage_state"] = storage_state
                else:
                    raise TypeError("storage_state must be a path, dictionary or None.")

            if locale:
                options["locale"] = locale
            if timezone_id:
                options["timezone_id"] = timezone_id

            context = self._browser.new_context(**options)
            self._sessions[profile_id] = context
            return context
        except Exception:
            self._release_profile_lock(profile_id)
            raise

    def context(self, profile_id: str) -> BrowserContext:
        profile_id = self._validate_profile_id(profile_id)
        try:
            return self._sessions[profile_id]
        except KeyError as exc:
            raise KeyError(f"Browser profile is not open: {profile_id}") from exc

    def new_page(self, profile_id: str):
        return self.context(profile_id).new_page()

    def save_state(self, profile_id: str, destination: str | Path) -> Path:
        context = self.context(profile_id)
        target = Path(destination).expanduser().resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        context.storage_state(path=str(target))
        return target

    def close_profile(self, profile_id: str) -> None:
        profile_id = self._validate_profile_id(profile_id)
        context = self._sessions.pop(profile_id, None)
        if context is None:
            self._release_profile_lock(profile_id)
            return
        try:
            if profile_id in self._profile_save_ids and self._profile_output_dir is not None:
                self._profile_output_dir.mkdir(parents=True, exist_ok=True)
                output_state = self._profile_output_dir / f"{profile_id}.json"
                context.storage_state(path=str(output_state))
                # Keep the latest state available to the next task in this same workflow.
                if self._profile_input_dir is not None:
                    self._profile_input_dir.mkdir(parents=True, exist_ok=True)
                    mirror = self._profile_input_dir / f"{profile_id}.json"
                    temporary = mirror.with_name(mirror.name + ".tmp")
                    shutil.copy2(output_state, temporary)
                    temporary.replace(mirror)
        finally:
            try:
                context.close()
            finally:
                self._release_profile_lock(profile_id)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        errors = []
        for profile_id in list(self._sessions):
            try:
                self.close_profile(profile_id)
            except Exception as exc:
                errors.append(f"{profile_id}: {type(exc).__name__}: {exc}")
        try:
            if self._browser is not None:
                self._browser.close()
        finally:
            self._browser = None
            if self._playwright is not None:
                self._playwright.stop()
                self._playwright = None
            for profile_id in list(self._profile_locks):
                try:
                    self._release_profile_lock(profile_id)
                except Exception:
                    pass
        if errors:
            raise RuntimeError("One or more browser profiles failed to close: " + "; ".join(errors))

    def __enter__(self) -> "BrowserSessionManager":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
