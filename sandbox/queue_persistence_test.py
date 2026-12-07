from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SERVER_SCRIPT = PROJECT_ROOT / "sandbox" / "queue_server.py"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def request(url: str, method: str = "GET", payload: dict | None = None, timeout: int = 10):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        raw = response.read()
        if "application/json" in response.headers.get("Content-Type", ""):
            return json.loads(raw.decode("utf-8"))
        return raw


def start_server(data_dir: Path, output_dir: Path, port: int, log_path: Path):
    handle = log_path.open("w", encoding="utf-8")
    process = subprocess.Popen(
        [
            sys.executable, "-u", str(SERVER_SCRIPT),
            "--host", "127.0.0.1",
            "--port", str(port),
            "--workers", "2",
            "--timeout-seconds", "60",
            "--max-queue", "100",
            "--data-dir", str(data_dir),
            "--output-dir", str(output_dir),
        ],
        cwd=PROJECT_ROOT,
        stdout=handle,
        stderr=subprocess.STDOUT,
    )
    base_url = f"http://127.0.0.1:{port}"
    for _ in range(120):
        if process.poll() is not None:
            handle.close()
            raise RuntimeError(f"Queue server exited during startup. Inspect {log_path}")
        try:
            health = request(base_url + "/health", timeout=2)
            if health.get("status") == "ok":
                return process, handle, base_url
        except (OSError, urllib.error.URLError, TimeoutError):
            time.sleep(0.25)
    process.kill()
    process.wait(timeout=10)
    handle.close()
    raise TimeoutError("Queue server did not start within 30 seconds.")


def stop_server(process: subprocess.Popen, handle, base_url: str) -> None:
    try:
        response = request(base_url + "/shutdown", method="POST", payload={}, timeout=5)
        if response.get("status") != "shutting-down":
            raise RuntimeError(f"Unexpected shutdown response: {response}")
        process.wait(timeout=30)
        if process.returncode != 0:
            raise RuntimeError(f"Queue server exited with code {process.returncode}.")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        handle.close()


def task(task_id: str, marker: str) -> dict:
    code = (
        "import os\n"
        "from pathlib import Path\n"
        "artifacts = Path(os.environ['CLOUD_TASK_ARTIFACTS'])\n"
        "marker = os.environ['PERSIST_MARKER']\n"
        "(artifacts / 'persistent.txt').write_text(marker, encoding='utf-8')\n"
        "print('PERSISTENCE_OK=' + marker, flush=True)\n"
    )
    return {
        "id": task_id,
        "name": f"Persistence probe {task_id}",
        "code": code,
        "env": {"PERSIST_MARKER": marker},
        "timeout_seconds": 30,
    }


def wait_success(base_url: str, task_id: str) -> dict:
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        record = request(base_url + f"/tasks/{task_id}", timeout=5)
        if record.get("status") == "success":
            return record
        if record.get("status") in {"failed", "timeout", "cancelled"}:
            raise RuntimeError(f"Persistence probe failed: {record}")
        time.sleep(0.2)
    raise TimeoutError(f"Task {task_id} did not finish.")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="cloud-queue-persistence-") as temp:
        root = Path(temp)
        data_dir = root / "state"
        output_dir = root / "output"
        data_dir.mkdir()
        output_dir.mkdir()
        port = free_port()
        base_url = f"http://127.0.0.1:{port}"

        # First process: execute a task and persist its result and artifact.
        first, first_log, base_url = start_server(
            data_dir, output_dir, port, root / "server-first.log"
        )
        try:
            accepted = request(
                base_url + "/tasks",
                method="POST",
                payload={"task": task("before-restart", "saved-before-restart")},
            )
            if accepted.get("accepted") != 1:
                raise RuntimeError(f"First task was not accepted: {accepted}")
            first_record = wait_success(base_url, "before-restart")
            first_artifact = request(
                base_url + "/tasks/before-restart/artifacts/persistent.txt"
            )
            if first_artifact != b"saved-before-restart":
                raise RuntimeError("The first task artifact did not contain the expected data.")
        finally:
            stop_server(first, first_log, base_url)

        # Second process: load the same SQLite DB and output directory.
        second, second_log, base_url = start_server(
            data_dir, output_dir, port, root / "server-second.log"
        )
        try:
            restored = request(base_url + "/tasks/before-restart")
            if restored.get("status") != "success":
                raise RuntimeError(f"Completed task state was not restored: {restored}")
            restored_artifact = request(
                base_url + "/tasks/before-restart/artifacts/persistent.txt"
            )
            if restored_artifact != b"saved-before-restart":
                raise RuntimeError("Task artifact was not available after the server restart.")

            accepted = request(
                base_url + "/tasks",
                method="POST",
                payload={"task": task("after-restart", "executed-after-restart")},
            )
            if accepted.get("accepted") != 1:
                raise RuntimeError(f"Post-restart task was not accepted: {accepted}")
            second_record = wait_success(base_url, "after-restart")
            second_artifact = request(
                base_url + "/tasks/after-restart/artifacts/persistent.txt"
            )
            if second_artifact != b"executed-after-restart":
                raise RuntimeError("The post-restart task artifact is incorrect.")

            state = request(base_url + "/tasks")
            if state.get("task_count") != 2 or state["counts"]["success"] != 2:
                raise RuntimeError(f"Restored queue counts were unexpected: {state}")
        finally:
            stop_server(second, second_log, base_url)

        report = {
            "status": "success",
            "checks": {
                "completed_task_state_survives_restart": True,
                "artifact_survives_restart": True,
                "new_task_executes_after_restart": True,
                "sqlite_queue_contains_both_tasks": True,
            },
            "first_task_status": first_record["status"],
            "second_task_status": second_record["status"],
            "task_count_after_restart": state["task_count"],
            "database_file_bytes": (data_dir / "queue.sqlite3").stat().st_size,
            "artifact_directory_retained": True,
        }
        report_path = PROJECT_ROOT / "cloud-sandbox-output" / "persistence-test.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
        print("CLOUD_SANDBOX_QUEUE_PERSISTENCE=SUCCESS", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
