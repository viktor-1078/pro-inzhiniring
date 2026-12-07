from __future__ import annotations

import argparse
import concurrent.futures
import json
import mimetypes
import re
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote, urlsplit

import worker as sandbox_worker
from queue_store import QueueStore


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class QueueManager:
    def __init__(
        self,
        workers: int,
        default_timeout: int,
        max_queue: int,
        database_path: Path,
    ) -> None:
        self.workers = workers
        self.default_timeout = default_timeout
        self.max_queue = max_queue
        self.lock = threading.RLock()
        self.executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=workers,
            thread_name_prefix="cloud-queue-worker",
        )
        self.store = QueueStore(database_path)
        self.records: dict[str, dict] = {}
        self.tasks: dict[str, dict] = {}
        self.cancel_events: dict[str, threading.Event] = {}
        self.futures: dict[str, concurrent.futures.Future] = {}
        self.running = 0
        self.peak_running = 0
        self.closed = False
        self._restore()

    def _public_record(self, record: dict) -> dict:
        return {
            key: value
            for key, value in record.items()
            if key not in {"code", "files", "env", "args"}
        }

    def _save(self, task_id: str) -> None:
        self.store.save(self.tasks[task_id], self.records[task_id])

    def _restore(self) -> None:
        restored_queued = []
        interrupted = 0
        for task, record in self.store.load_all():
            task_id = record["id"]
            self.tasks[task_id] = task
            self.records[task_id] = record
            status = record.get("status")
            if status in {"running", "cancelling"}:
                record.update({
                    "status": "failed",
                    "finished_at_utc": utc_now(),
                    "error": (
                        "Queue process restarted while this task was active. "
                        "It was not replayed automatically to avoid duplicate side effects."
                    ),
                })
                self.store.save(task, record)
                interrupted += 1
            elif status == "queued":
                restored_queued.append(task_id)

        for task_id in restored_queued:
            event = threading.Event()
            self.cancel_events[task_id] = event
            future = self.executor.submit(self._execute, task_id, event)
            self.futures[task_id] = future

        if restored_queued or interrupted:
            print(
                f"QUEUE_RECOVERY queued_resumed={len(restored_queued)} "
                f"active_marked_failed={interrupted}",
                flush=True,
            )

    def submit_many(self, tasks: list[dict]) -> list[dict]:
        sandbox_worker.validate_manifest({"tasks": tasks})
        with self.lock:
            if self.closed:
                raise RuntimeError("Queue is shutting down.")
            if len(self.records) + len(tasks) > self.max_queue:
                raise ValueError(f"Queue capacity is {self.max_queue} tasks.")
            ids = [task["id"] for task in tasks]
            if len(ids) != len(set(ids)) or any(task_id in self.records for task_id in ids):
                raise ValueError("Task IDs must be unique within the request and queue.")

            accepted = []
            for task in tasks:
                task_id = task["id"]
                record = {
                    "id": task_id,
                    "name": task.get("name", task_id),
                    "status": "queued",
                    "created_at_utc": utc_now(),
                    "started_at_utc": None,
                    "finished_at_utc": None,
                    "duration_seconds": None,
                    "attempt": 1,
                    "error": None,
                    "artifacts": [],
                }
                event = threading.Event()
                self.records[task_id] = record
                self.tasks[task_id] = task
                self.cancel_events[task_id] = event
                self._save(task_id)
                future = self.executor.submit(self._execute, task_id, event)
                self.futures[task_id] = future
                accepted.append(self._public_record(record))
            return accepted

    def _execute(self, task_id: str, cancel_event: threading.Event) -> None:
        with self.lock:
            record = self.records[task_id]
            if cancel_event.is_set():
                record.update({
                    "status": "cancelled",
                    "finished_at_utc": utc_now(),
                    "error": "Cancelled before a worker started.",
                })
                self._save(task_id)
                return
            record["status"] = "running"
            record["started_at_utc"] = utc_now()
            self.running += 1
            self.peak_running = max(self.peak_running, self.running)
            self._save(task_id)

        started = time.perf_counter()
        try:
            result = sandbox_worker.run_task(
                self.tasks[task_id],
                self.default_timeout,
                cancel_event=cancel_event,
            )
            with self.lock:
                record.update({
                    "status": result["status"],
                    "finished_at_utc": result["finished_at_utc"],
                    "duration_seconds": result["duration_seconds"],
                    "exit_code": result["exit_code"],
                    "error": result["error"],
                    "artifacts": result["artifacts"],
                    "stdout": result["stdout"],
                    "stderr": result["stderr"],
                    "workspace": result["workspace"],
                })
                self._save(task_id)
        except Exception as exc:
            with self.lock:
                record.update({
                    "status": "cancelled" if cancel_event.is_set() else "failed",
                    "finished_at_utc": utc_now(),
                    "duration_seconds": round(time.perf_counter() - started, 3),
                    "error": f"{type(exc).__name__}: {exc}",
                })
                self._save(task_id)
        finally:
            with self.lock:
                self.running -= 1

    def cancel(self, task_id: str) -> dict | None:
        with self.lock:
            record = self.records.get(task_id)
            if record is None:
                return None
            if record["status"] in {"success", "failed", "timeout", "cancelled"}:
                return self._public_record(record)
            event = self.cancel_events[task_id]
            event.set()
            future = self.futures.get(task_id)
            if record["status"] == "queued" and future is not None and future.cancel():
                record.update({
                    "status": "cancelled",
                    "finished_at_utc": utc_now(),
                    "error": "Cancelled while waiting in the queue.",
                })
                self._save(task_id)
            elif record["status"] == "running":
                record["status"] = "cancelling"
                self._save(task_id)
            return self._public_record(record)

    def get(self, task_id: str) -> dict | None:
        with self.lock:
            record = self.records.get(task_id)
            return self._public_record(record) if record is not None else None

    def list(self) -> dict:
        with self.lock:
            items = [self._public_record(item) for item in self.records.values()]
            counts = {key: 0 for key in ("queued", "running", "cancelling", "success", "failed", "timeout", "cancelled")}
            for item in items:
                counts[item["status"]] = counts.get(item["status"], 0) + 1
            return {
                "task_count": len(items),
                "counts": counts,
                "active_workers": self.running,
                "max_simultaneous_workers": self.peak_running,
                "workers_available": max(0, self.workers - self.running),
                "tasks": items,
            }

    def artifact_path(self, task_id: str, relative_path: str) -> Path | None:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", task_id):
            return None
        base = (sandbox_worker.OUTPUT_ROOT / "tasks" / task_id / "artifacts").resolve()
        target = (base / relative_path).resolve()
        if not target.is_relative_to(base) or not target.is_file():
            return None
        return target

    def log_path(self, task_id: str, stream: str) -> Path | None:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", task_id):
            return None
        if stream not in {"stdout", "stderr"}:
            return None
        base = (sandbox_worker.OUTPUT_ROOT / "tasks" / task_id).resolve()
        target = (base / f"{stream}.log").resolve()
        if not target.is_relative_to(base) or not target.is_file():
            return None
        return target

    def shutdown(self) -> None:
        with self.lock:
            self.closed = True
        self.executor.shutdown(wait=True, cancel_futures=False)
        self.store.close()


class QueueHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(manager: QueueManager, http_server: QueueHTTPServer):
    class Handler(BaseHTTPRequestHandler):
        server_version = "CloudSandboxQueue/1.0"

        def log_message(self, fmt: str, *args) -> None:
            print("[QUEUE-HTTP] " + (fmt % args), flush=True)

        def _json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict:
            raw_length = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_length)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length.") from exc
            if length < 1 or length > 4 * 1024 * 1024:
                raise ValueError("Request body must be between 1 byte and 4 MiB.")
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("Request body must be a JSON object.")
            return payload

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            parts = [unquote(x) for x in parsed.path.strip("/").split("/") if x]
            if parsed.path == "/health":
                self._json(200, {
                    "status": "ok",
                    "workers": manager.workers,
                    "queue": manager.list(),
                    "timestamp_utc": utc_now(),
                })
                return
            if parsed.path == "/tasks":
                self._json(200, manager.list())
                return
            if len(parts) == 2 and parts[0] == "tasks":
                record = manager.get(parts[1])
                if record is None:
                    self._json(404, {"error": "Task not found."})
                else:
                    self._json(200, record)
                return
            if len(parts) == 4 and parts[0] == "tasks" and parts[2] == "logs":
                target = manager.log_path(parts[1], parts[3])
                if target is None:
                    self._json(404, {"error": "Task log not found."})
                    return
                payload = target.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(payload)
                return
            if len(parts) >= 4 and parts[0] == "tasks" and parts[2] == "artifacts":
                relative_path = "/".join(parts[3:])
                target = manager.artifact_path(parts[1], relative_path)
                if target is None:
                    self._json(404, {"error": "Artifact not found."})
                    return
                payload = target.read_bytes()
                content_type = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Content-Disposition", f'attachment; filename="{target.name}"')
                self.end_headers()
                self.wfile.write(payload)
                return
            self._json(404, {"error": "Endpoint not found."})

        def do_POST(self) -> None:
            parsed = urlsplit(self.path)
            if parsed.path == "/tasks":
                try:
                    payload = self._read_json()
                    if "task" in payload:
                        tasks = [payload["task"]]
                    elif "tasks" in payload and isinstance(payload["tasks"], list):
                        tasks = payload["tasks"]
                    else:
                        raise ValueError("Send either 'task' or 'tasks' in the JSON body.")
                    if not tasks:
                        raise ValueError("At least one task is required.")
                    accepted = manager.submit_many(tasks)
                    self._json(202, {
                        "accepted": len(accepted),
                        "tasks": accepted,
                    })
                except (ValueError, TypeError, json.JSONDecodeError) as exc:
                    self._json(400, {"error": str(exc)})
                except RuntimeError as exc:
                    self._json(503, {"error": str(exc)})
                return
            if parsed.path == "/shutdown":
                self._json(202, {"status": "shutting-down"})
                threading.Thread(target=http_server.shutdown, daemon=True).start()
                return
            parts = [unquote(x) for x in parsed.path.strip("/").split("/") if x]
            if len(parts) == 3 and parts[0] == "tasks" and parts[2] == "cancel":
                record = manager.cancel(parts[1])
                if record is None:
                    self._json(404, {"error": "Task not found."})
                else:
                    self._json(202, record)
                return
            self._json(404, {"error": "Endpoint not found."})

        def do_DELETE(self) -> None:
            parts = [unquote(x) for x in self.path.strip("/").split("/") if x]
            if len(parts) == 2 and parts[0] == "tasks":
                record = manager.cancel(parts[1])
                if record is None:
                    self._json(404, {"error": "Task not found."})
                else:
                    self._json(202, record)
                return
            self._json(404, {"error": "Endpoint not found."})

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description="HTTP task queue for the Cloud Agent sandbox.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--workers", type=int, default=32)
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--max-queue", type=int, default=1000)
    parser.add_argument(
        "--data-dir",
        default=str(Path(__file__).resolve().parents[1] / "cloud-sandbox-data"),
        help="Persistent directory containing queue.sqlite3.",
    )
    parser.add_argument(
        "--output-dir",
        default=str(Path(__file__).resolve().parents[1] / "cloud-sandbox-output"),
        help="Persistent task workspaces, logs and artifacts directory.",
    )
    args = parser.parse_args()

    if not 1 <= args.workers <= 128:
        parser.error("--workers must be between 1 and 128.")
    if not 5 <= args.timeout_seconds <= 1800:
        parser.error("--timeout-seconds must be between 5 and 1800.")
    if not 1 <= args.max_queue <= 10000:
        parser.error("--max-queue must be between 1 and 10000.")

    data_dir = Path(args.data_dir).expanduser().resolve()
    output_dir = Path(args.output_dir).expanduser().resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "shared").mkdir(exist_ok=True)

    # The HTTP queue must not erase the database or previous task artifacts on startup.
    sandbox_worker.OUTPUT_ROOT = output_dir
    sandbox_worker.ARGS = SimpleNamespace(workers=args.workers)
    sandbox_worker.START_GATE_EPOCH = 0.0
    manager = QueueManager(
        args.workers,
        args.timeout_seconds,
        args.max_queue,
        data_dir / "queue.sqlite3",
    )

    server = QueueHTTPServer((args.host, args.port), make_handler(manager, None))
    server.RequestHandlerClass = make_handler(manager, server)
    actual_host, actual_port = server.server_address[:2]
    print(
        f"QUEUE_SERVER_READY host={actual_host} port={actual_port} "
        f"database={data_dir / 'queue.sqlite3'} output={output_dir}",
        flush=True,
    )

    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
        manager.shutdown()
        summary = manager.list()
        (output_dir / "queue-summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        lines = [
            "# Cloud Sandbox Queue API",
            "",
            f"- Tasks accepted: {summary['task_count']}",
            f"- Maximum simultaneous workers: {summary['max_simultaneous_workers']}",
            f"- Successful: {summary['counts']['success']}",
            f"- Failed: {summary['counts']['failed']}",
            f"- Timed out: {summary['counts']['timeout']}",
            f"- Cancelled: {summary['counts']['cancelled']}",
            "",
            "| Task | Status | Duration | Artifacts |",
            "|---|---|---:|---:|",
        ]
        for item in summary["tasks"]:
            lines.append(
                f"| {item['id']} | {item['status']} | {item.get('duration_seconds', '')} | "
                f"{len(item.get('artifacts', []))} |"
            )
        (output_dir / "queue-summary.md").write_text(
            "\n".join(lines),
            encoding="utf-8",
        )
        print("CLOUD_SANDBOX_QUEUE_API=" + (
            "SUCCESS" if summary["counts"]["failed"] == 0 and summary["counts"]["timeout"] == 0 else "FAILED"
        ), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
