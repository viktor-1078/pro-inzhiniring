from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import subprocess
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SERVER_SCRIPT = PROJECT_ROOT / "sandbox" / "queue_server.py"


def request_json(url: str, method: str = "GET", payload: dict | None = None, timeout: int = 20):
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        raw = response.read()
        content_type = response.headers.get("Content-Type", "")
        if "application/json" in content_type:
            return json.loads(raw.decode("utf-8"))
        return raw


def make_inline_code() -> str:
    return '''from __future__ import annotations
import csv, hashlib, json, os, subprocess, sys, time, urllib.request
from datetime import datetime, timezone
from pathlib import Path

workspace = Path(os.environ["CLOUD_TASK_WORKSPACE"])
artifacts = Path(os.environ["CLOUD_TASK_ARTIFACTS"])
kind = os.environ.get("QUEUE_KIND", "transform")
label = os.environ.get("QUEUE_LABEL", os.environ.get("CLOUD_TASK_ID", "queue-task"))
time.sleep(3)

if kind == "transform":
    data = json.loads((workspace / "input" / "records.json").read_text(encoding="utf-8"))
    values = data["values"]
    result = {"task": label, "kind": kind, "records": len(values), "sum": sum(values),
              "sha256": hashlib.sha256(json.dumps(values).encode()).hexdigest()}
    with (artifacts / "output.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["index", "value"])
        writer.writerows(enumerate(values, 1))
elif kind == "binary":
    blob = (workspace / "input" / "payload.bin").read_bytes()
    result = {"task": label, "kind": kind, "bytes": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}
elif kind == "http":
    req = urllib.request.Request("https://example.com/", headers={"User-Agent": "CloudSandboxQueueTest/1.0"})
    with urllib.request.urlopen(req, timeout=30) as response:
        body = response.read()
        result = {"task": label, "kind": kind, "status": response.status,
                  "bytes": len(body), "contains_marker": b"Example Domain" in body}
    if result["status"] != 200:
        raise RuntimeError(f"HTTP status {result['status']}")
elif kind == "child":
    done = subprocess.run([sys.executable, "-c",
        "import json,os; print(json.dumps({'pid':os.getpid(),'status':'child-ok'}))"],
        capture_output=True, text=True, encoding="utf-8", timeout=30, check=True)
    result = {"task": label, "kind": kind, "child": json.loads(done.stdout)}
elif kind == "slow":
    print("CANCELLATION_PROBE_RUNNING", flush=True)
    time.sleep(30)
    result = {"task": label, "kind": kind, "unexpectedly_finished": True}
elif kind == "chrome":
    from playwright.sync_api import sync_playwright
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        try:
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            tabs = []
            for index in range(1, 6):
                page = context.new_page()
                response = page.goto("https://example.com/", wait_until="domcontentloaded", timeout=45000)
                if response is None or response.status != 200 or page.title() != "Example Domain":
                    raise RuntimeError(f"Chrome tab {index} failed to load")
                tabs.append({"tab": index, "status": response.status, "title": page.title()})
                if index == 1:
                    page.screenshot(path=str(artifacts / "queue-chrome.png"), full_page=True)
            result = {"task": label, "kind": kind, "browser_version": browser.version, "tabs": tabs}
            context.close()
        finally:
            browser.close()
else:
    raise ValueError(f"Unsupported QUEUE_KIND: {kind}")

result["finished_utc"] = datetime.now(timezone.utc).isoformat()
(artifacts / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps(result, ensure_ascii=False, indent=2))
'''


def build_tasks() -> list[dict]:
    code = make_inline_code()
    tasks = [{
        "id": "queue-cancel-probe",
        "name": "Long-running queue task that is cancelled through DELETE",
        "code": code,
        "env": {"QUEUE_KIND": "slow", "QUEUE_LABEL": "cancel-this-task"},
        "timeout_seconds": 180,
    }]

    # The first wave contains 24 transforms plus all browser/network/process variants.
    # This keeps meaningful mixed workloads active together at the 32-worker setting.
    for index in range(1, 25):
        values = [((index * 17) + (item * 11)) % 100000 for item in range(1200)]
        tasks.append({
            "id": f"queue-transform-{index:02d}",
            "name": f"Queued inline data transformation {index}",
            "code": code,
            "env": {"QUEUE_KIND": "transform", "QUEUE_LABEL": f"transform-{index:02d}"},
            "files": {"input/records.json": json.dumps({"values": values, "batch": index})},
        })

    binary_payload = bytes((index * 37) % 256 for index in range(192 * 1024))
    tasks.append({
        "id": "queue-binary-file",
        "name": "Queued binary input file processing",
        "code": code,
        "env": {"QUEUE_KIND": "binary", "QUEUE_LABEL": "binary-192-kib"},
        "files": {"input/payload.bin": {"base64": base64.b64encode(binary_payload).decode("ascii")}},
    })

    tasks.append({
        "id": "queue-child-process",
        "name": "Queued child Python process",
        "code": code,
        "env": {"QUEUE_KIND": "child", "QUEUE_LABEL": "child-process"},
    })

    for index in range(1, 5):
        tasks.append({
            "id": f"queue-http-{index}",
            "name": f"Queued live HTTP request {index}",
            "code": code,
            "env": {"QUEUE_KIND": "http", "QUEUE_LABEL": f"http-{index}"},
        })

    for index in range(1, 3):
        tasks.append({
            "id": f"queue-chrome-session-{index}",
            "name": f"Queued independent Chrome session {index}, five tabs",
            "code": code,
            "env": {"QUEUE_KIND": "chrome", "QUEUE_LABEL": f"chrome-{index}"},
            "timeout_seconds": 180,
        })

    for index in range(25, 41):
        values = [((index * 19) + (item * 13)) % 50000 for item in range(1000)]
        tasks.append({
            "id": f"queue-transform-{index:02d}",
            "name": f"Queued second-wave data transformation {index}",
            "code": code,
            "env": {"QUEUE_KIND": "transform", "QUEUE_LABEL": f"transform-{index:02d}"},
            "files": {"input/records.json": json.dumps({"values": values, "batch": index})},
        })

    if len(tasks) != 49:
        raise RuntimeError(f"Expected 49 queue tasks, got {len(tasks)}.")
    return tasks


def main() -> int:
    parser = argparse.ArgumentParser(description="HTTP client smoke test for the Cloud Sandbox task queue.")
    parser.add_argument("--workers", type=int, default=32)
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--max-wait-seconds", type=int, default=300)
    args = parser.parse_args()

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    base_url = f"http://127.0.0.1:{port}"
    test_data_dir = PROJECT_ROOT / ".queue-api-test-state"
    test_output_dir = PROJECT_ROOT / "cloud-sandbox-output"
    if test_data_dir.exists():
        shutil.rmtree(test_data_dir)
    if test_output_dir.exists():
        shutil.rmtree(test_output_dir)
    test_data_dir.mkdir(parents=True)
    test_output_dir.mkdir(parents=True)

    server_log_temp = PROJECT_ROOT / ".queue-server.log"
    log_handle = server_log_temp.open("w", encoding="utf-8")
    server = subprocess.Popen(
        [
            sys.executable, "-u", str(SERVER_SCRIPT),
            "--host", "127.0.0.1",
            "--port", str(port),
            "--workers", str(args.workers),
            "--timeout-seconds", str(args.timeout_seconds),
            "--max-queue", "1000",
            "--data-dir", str(test_data_dir),
            "--output-dir", str(test_output_dir),
        ],
        cwd=PROJECT_ROOT,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0,
        start_new_session=(os.name != "nt"),
    )

    try:
        healthy = False
        for _ in range(120):
            if server.poll() is not None:
                raise RuntimeError(f"Queue server exited before becoming ready. Log: {server_log}")
            try:
                health = request_json(base_url + "/health", timeout=2)
                if health.get("status") == "ok":
                    healthy = True
                    break
            except (OSError, urllib.error.URLError, TimeoutError):
                time.sleep(0.25)
        if not healthy:
            raise TimeoutError("Queue server did not become ready within 30 seconds.")

        print(f"QUEUE_SERVER_HEALTHY url={base_url}", flush=True)
        tasks = build_tasks()
        accepted = 0
        cancelled_task_verified = False
        for task in tasks:
            response = request_json(base_url + "/tasks", method="POST", payload={"task": task}, timeout=30)
            if response.get("accepted") != 1:
                raise RuntimeError(f"Queue did not accept task {task['id']}: {response}")
            accepted += 1

            if task["id"] == "queue-cancel-probe":
                deadline = time.monotonic() + 20
                marker_seen = False
                while time.monotonic() < deadline:
                    current = request_json(base_url + "/tasks/queue-cancel-probe", timeout=5)
                    if current["status"] == "running":
                        try:
                            live_log = request_json(
                                base_url + "/tasks/queue-cancel-probe/logs/stdout",
                                timeout=5,
                            )
                            if b"CANCELLATION_PROBE_RUNNING" in live_log:
                                marker_seen = True
                                break
                        except urllib.error.HTTPError as exc:
                            if exc.code != 404:
                                raise
                    time.sleep(0.1)
                if not marker_seen:
                    raise RuntimeError("Cancellation probe did not enter its long-running code branch.")
                cancel_response = request_json(
                    base_url + "/tasks/queue-cancel-probe",
                    method="DELETE",
                    timeout=10,
                )
                if cancel_response.get("status") not in {"cancelling", "cancelled"}:
                    raise RuntimeError(f"Queue did not accept running-task cancellation: {cancel_response}")
                cancelled_task_verified = True
                print("QUEUE_RUNNING_TASK_CANCEL_REQUESTED=YES", flush=True)

        if not cancelled_task_verified:
            raise RuntimeError("Running-task cancellation was not exercised.")
        print(f"QUEUE_ACCEPTED={accepted}", flush=True)

        started = time.monotonic()
        last_counts = None
        final_state = None
        while time.monotonic() - started < args.max_wait_seconds:
            final_state = request_json(base_url + "/tasks", timeout=20)
            counts = final_state["counts"]
            if counts != last_counts:
                print(
                    "QUEUE_STATUS "
                    + json.dumps({
                        "counts": counts,
                        "active_workers": final_state["active_workers"],
                        "peak_workers": final_state["max_simultaneous_workers"],
                    }),
                    flush=True,
                )
                last_counts = dict(counts)
            terminal = sum(counts.get(key, 0) for key in ("success", "failed", "timeout", "cancelled"))
            if terminal == accepted:
                break
            time.sleep(0.3)
        else:
            raise TimeoutError(f"Queue did not finish {accepted} tasks within {args.max_wait_seconds} seconds.")

        if final_state is None:
            raise RuntimeError("Queue returned no final status.")

        if (
            final_state["counts"]["success"] != accepted - 1
            or final_state["counts"]["cancelled"] != 1
        ):
            failed = [
                task for task in final_state["tasks"]
                if task["status"] not in {"success", "cancelled"}
            ]
            raise RuntimeError(
                "Queue completion counts were unexpected: "
                + json.dumps({"counts": final_state["counts"], "unexpected": failed}, ensure_ascii=False)
            )
        cancelled_state = request_json(base_url + "/tasks/queue-cancel-probe", timeout=10)
        if cancelled_state.get("status") != "cancelled":
            raise RuntimeError(f"Running task was not fully cancelled: {cancelled_state}")

        if final_state["max_simultaneous_workers"] != args.workers:
            raise RuntimeError(
                f"Expected peak concurrency {args.workers}, got {final_state['max_simultaneous_workers']}."
            )

        # Retrieve representative results through the HTTP API, not direct filesystem access.
        with urllib.request.urlopen(
            base_url + "/tasks/queue-transform-01/artifacts/result.json", timeout=20
        ) as response:
            result_json = response.read()
        result_payload = json.loads(result_json.decode("utf-8"))
        if result_payload.get("records") != 1200:
            raise RuntimeError("Downloaded JSON result did not match the input record count.")

        csv_payload = request_json(
            base_url + "/tasks/queue-transform-01/artifacts/output.csv",
            timeout=20,
        )
        if b"index,value" not in csv_payload[:100]:
            raise RuntimeError("Downloaded CSV artifact is invalid.")

        screenshot = request_json(
            base_url + "/tasks/queue-chrome-session-1/artifacts/queue-chrome.png",
            timeout=30,
        )
        if not screenshot.startswith(b"\x89PNG\r\n\x1a\n"):
            raise RuntimeError("Chrome screenshot download is not a PNG file.")

        print(json.dumps({
            "queue_tasks_accepted": accepted,
            "successful": final_state["counts"]["success"],
            "cancelled": final_state["counts"]["cancelled"],
            "failed": final_state["counts"]["failed"],
            "timed_out": final_state["counts"]["timeout"],
            "peak_simultaneous_workers": final_state["max_simultaneous_workers"],
            "running_task_cancellation": "confirmed",
            "binary_input_bytes": 192 * 1024,
            "http_tasks": 4,
            "chrome_sessions": 2,
            "chrome_tabs": 10,
            "downloaded_artifacts": {
                "json_bytes": len(result_json),
                "csv_bytes": len(csv_payload),
                "screenshot_bytes": len(screenshot),
            },
        }, ensure_ascii=False, indent=2), flush=True)

        response = request_json(base_url + "/shutdown", method="POST", payload={})
        if response.get("status") != "shutting-down":
            raise RuntimeError(f"Queue server did not acknowledge shutdown: {response}")

        server.wait(timeout=45)
        if server.returncode != 0:
            raise RuntimeError(f"Queue server exited with code {server.returncode}. Log: {server_log_temp}")

        server_log = PROJECT_ROOT / "cloud-sandbox-output" / "queue-server.log"
        shutil.copy2(server_log_temp, server_log)
        print(f"QUEUE_SERVER_LOG={server_log}", flush=True)
        print("CLOUD_SANDBOX_QUEUE_API_TEST=SUCCESS", flush=True)
        return 0
    finally:
        if server.poll() is None:
            try:
                request_json(base_url + "/shutdown", method="POST", payload={}, timeout=3)
                server.wait(timeout=15)
            except Exception:
                server.kill()
                server.wait(timeout=10)
        log_handle.close()


if __name__ == "__main__":
    raise SystemExit(main())
