from __future__ import annotations

import json
import os
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import sync_playwright

from browser_sessions import BrowserSessionManager


class MockCookieServer(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/login":
            account = parse_qs(parsed.query).get("account", ["unknown"])[0]
            self.send_response(200)
            self.send_header("Set-Cookie", f"account={account}; Path=/; SameSite=Lax")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(f'<span id="account">{account}</span>'.encode("utf-8"))
            return
        if parsed.path == "/whoami":
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
            account = cookies["account"].value if "account" in cookies else "none"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(f'<span id="account">{account}</span>'.encode("utf-8"))
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args) -> None:
        pass


def main() -> int:
    import tempfile

    with tempfile.TemporaryDirectory(prefix="browser-session-manager-test-") as temp:
        root = Path(temp)
        loaded = root / "loaded"
        updated = root / "updated"
        loaded.mkdir()
        updated.mkdir()
        os.environ["CLOUD_BROWSER_PROFILE_IDS"] = json.dumps(["alpha", "beta"])
        os.environ["CLOUD_BROWSER_PROFILE_LOAD_IDS"] = json.dumps(["alpha"])
        os.environ["CLOUD_BROWSER_PROFILE_SAVE_IDS"] = json.dumps(["beta"])
        os.environ["CLOUD_BROWSER_PROFILE_DIR"] = str(loaded)
        os.environ["CLOUD_BROWSER_PROFILE_OUTPUT_DIR"] = str(updated)
        os.environ["CLOUD_BROWSER_PROFILE_LOCK_DIR"] = str(root / "locks")

        server = ThreadingHTTPServer(("127.0.0.1", 0), MockCookieServer)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"

        try:
            # Seed profile alpha as if the host dispatcher decrypted it from GitHub.
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(channel="chrome", headless=True)
                context = browser.new_context()
                page = context.new_page()
                page.goto(base + "/login?account=alpha", wait_until="domcontentloaded")
                context.storage_state(path=str(loaded / "alpha.json"))
                context.close()
                browser.close()

            manager = BrowserSessionManager(channel="chrome", headless=True)
            alpha = manager.open("alpha")
            beta = manager.open("beta")
            alpha_page = manager.new_page("alpha")
            beta_page = manager.new_page("beta")

            alpha_page.goto(base + "/whoami", wait_until="domcontentloaded")
            alpha_loaded = alpha_page.locator("#account").inner_text() == "alpha"

            beta_page.goto(base + "/whoami", wait_until="domcontentloaded")
            beta_starts_empty = beta_page.locator("#account").inner_text() == "none"
            beta_page.goto(base + "/login?account=beta", wait_until="domcontentloaded")
            beta_second_tab = manager.new_page("beta")
            alpha_second_tab = manager.new_page("alpha")
            beta_second_tab.goto(base + "/whoami", wait_until="domcontentloaded")
            alpha_second_tab.goto(base + "/whoami", wait_until="domcontentloaded")

            isolated = (
                alpha_loaded
                and alpha_second_tab.locator("#account").inner_text() == "alpha"
                and beta_second_tab.locator("#account").inner_text() == "beta"
            )

            rejected_undeclared = False
            try:
                manager.open("gamma")
            except ValueError:
                rejected_undeclared = True

            manager.close_profile("beta")
            # Closing the first profile writes the latest plaintext state to the
            # dispatcher output dir and mirrors it to the temp input dir.
            beta_saved = (updated / "beta.json").is_file() and (loaded / "beta.json").is_file()

            # A second manager in the same runner sees the updated mirrored state.
            # Close the first Playwright event loop before creating another
            # sync Playwright manager on this thread.
            manager.close()
            alpha_not_saved = not (updated / "alpha.json").exists()

            # Simulate the next task's manifest: it explicitly requests beta
            # to be loaded from the encrypted vault and saved again.
            os.environ["CLOUD_BROWSER_PROFILE_IDS"] = json.dumps(["beta"])
            os.environ["CLOUD_BROWSER_PROFILE_LOAD_IDS"] = json.dumps(["beta"])
            os.environ["CLOUD_BROWSER_PROFILE_SAVE_IDS"] = json.dumps(["beta"])

            second = BrowserSessionManager(channel="chrome", headless=True)
            second.open("beta")
            beta_restore_page = second.new_page("beta")
            beta_restore_page.goto(base + "/whoami", wait_until="domcontentloaded")
            restored = beta_restore_page.locator("#account").inner_text() == "beta"
            second.close()
            if not (isolated and rejected_undeclared and beta_starts_empty and beta_saved and restored and alpha_not_saved):
                raise RuntimeError(
                    "Browser profile auto load/save test failed: "
                    f"isolated={isolated}, undeclared_rejected={rejected_undeclared}, "
                    f"beta_starts_empty={beta_starts_empty}, beta_saved={beta_saved}, "
                    f"restored={restored}, alpha_not_saved={alpha_not_saved}"
                )

            result = {
                "status": "success",
                "existing_profile_auto_loaded": alpha_loaded,
                "save_only_profile_started_without_old_cookies": beta_starts_empty,
                "separate_profiles_kept_distinct_cookies": isolated,
                "undeclared_profile_rejected": rejected_undeclared,
                "updated_profile_written_to_output_dir": beta_saved,
                "updated_profile_mirrored_for_next_task": (loaded / "beta.json").is_file(),
                "same_runner_profile_state_restored": restored,
                "load_only_profile_not_saved": alpha_not_saved,
                "profile_ids": ["alpha", "beta"],
                "tabs_per_profile": 2,
                "mock_server_only": True,
                "real_profile_credentials_used": False,
            }
            output = Path(os.environ["CLOUD_TASK_ARTIFACTS"]) / "browser-session-manager-test.json"
            output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
            print("BROWSER_SESSION_MANAGER_TEST=SUCCESS")
            print(json.dumps(result, ensure_ascii=False, indent=2))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            for name in (
                "CLOUD_BROWSER_PROFILE_IDS",
                "CLOUD_BROWSER_PROFILE_LOAD_IDS",
                "CLOUD_BROWSER_PROFILE_SAVE_IDS",
                "CLOUD_BROWSER_PROFILE_DIR",
                "CLOUD_BROWSER_PROFILE_OUTPUT_DIR",
                "CLOUD_BROWSER_PROFILE_LOCK_DIR",
            ):
                os.environ.pop(name, None)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
