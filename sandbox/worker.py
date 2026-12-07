from __future__ import annotations

import argparse
import base64
import concurrent.futures
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
UPLOADS_ROOT = (PROJECT_ROOT / "uploads").resolve()
OUTPUT_ROOT = PROJECT_ROOT / "cloud-sandbox-output"
MAX_TASK_INPUT_FILE_BYTES = 50 * 1024 * 1024
MAX_TASK_INPUT_TOTAL_BYTES = 200 * 1024 * 1024
ACTIVE_LOCK = threading.Lock()
ACTIVE_TASKS = 0
MAX_ACTIVE_TASKS = 0
ARGS = None
START_GATE_EPOCH = 0.0


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def terminate_process_tree(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True,
                timeout=10,
                check=False,
            )
        else:
            os.killpg(process.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        try:
            process.kill()
        except OSError:
            pass
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def safe_workspace_path(workspace: Path, relative_path: str) -> Path:
    if not isinstance(relative_path, str) or not relative_path.strip():
        raise ValueError("Task input file paths must be non-empty strings.")
    candidate = Path(relative_path)
    if candidate.is_absolute() or any(part in ("", ".", "..") for part in candidate.parts):
        raise ValueError(f"Task input path must be relative and cannot traverse directories: {relative_path!r}")
    resolved = (workspace / candidate).resolve()
    if not resolved.is_relative_to(workspace.resolve()):
        raise ValueError(f"Task input path escapes its workspace: {relative_path!r}")
    return resolved


def prepare_task_inputs(task: dict, workspace: Path) -> None:
    files = task.get("files", {})
    if not isinstance(files, dict):
        raise ValueError("Task 'files' must be an object mapping relative paths to file contents.")
    if len(files) > 256:
        raise ValueError("A task may provide at most 256 input files.")

    total_bytes = 0
    for relative_path, specification in files.items():
        target = safe_workspace_path(workspace, relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)

        if isinstance(specification, dict) and isinstance(specification.get("runner_path"), str):
            # Internal dispatcher descriptor: only checkout files from uploads/
            # can be copied into a task workspace. Copy in bounded chunks.
            source_relative = Path(specification["runner_path"])
            if source_relative.is_absolute() or any(part in {"", ".", ".."} for part in source_relative.parts):
                raise ValueError(f"Unsafe runner input path for {relative_path!r}.")
            source = (PROJECT_ROOT / source_relative).resolve()
            if not source.is_relative_to(UPLOADS_ROOT) or not source.is_file():
                raise FileNotFoundError(f"Runner input source is missing or outside uploads/: {specification['runner_path']}")
            size = source.stat().st_size
            if size > MAX_TASK_INPUT_FILE_BYTES:
                raise ValueError(
                    f"Input file {relative_path!r} exceeds {MAX_TASK_INPUT_FILE_BYTES} bytes."
                )
            total_bytes += size
            if total_bytes > MAX_TASK_INPUT_TOTAL_BYTES:
                raise ValueError(
                    f"Task input files exceed the {MAX_TASK_INPUT_TOTAL_BYTES}-byte aggregate limit."
                )
            with source.open("rb") as source_stream, target.open("wb") as target_stream:
                shutil.copyfileobj(source_stream, target_stream, length=1024 * 1024)
            continue

        if isinstance(specification, str):
            payload = specification.encode("utf-8")
        elif isinstance(specification, dict) and isinstance(specification.get("content"), str):
            encoding = specification.get("encoding", "utf-8")
            if encoding != "utf-8":
                raise ValueError(f"Unsupported text encoding for {relative_path!r}: {encoding!r}")
            payload = specification["content"].encode("utf-8")
        elif isinstance(specification, dict) and isinstance(specification.get("base64"), str):
            try:
                payload = base64.b64decode(specification["base64"], validate=True)
            except ValueError as exc:
                raise ValueError(f"Invalid base64 input file: {relative_path!r}") from exc
        else:
            raise ValueError(
                f"Input file {relative_path!r} must be a UTF-8 string, "
                "an object with 'content', 'base64', or an internal runner_path."
            )

        if len(payload) > MAX_TASK_INPUT_FILE_BYTES:
            raise ValueError(
                f"Input file {relative_path!r} exceeds {MAX_TASK_INPUT_FILE_BYTES} bytes."
            )
        total_bytes += len(payload)
        if total_bytes > MAX_TASK_INPUT_TOTAL_BYTES:
            raise ValueError(
                f"Task input files exceed the {MAX_TASK_INPUT_TOTAL_BYTES}-byte aggregate limit."
            )
        target.write_bytes(payload)


def run_task(
    task: dict,
    default_timeout: int,
    cancel_event: threading.Event | None = None,
    attempt: int = 1,
) -> dict:
    global ACTIVE_TASKS, MAX_ACTIVE_TASKS

    task_id = task["id"]
    task_name = task.get("name", task_id)
    task_root = OUTPUT_ROOT / "tasks" / task_id
    task_dir = task_root if attempt == 1 else task_root / "attempts" / str(attempt)
    workspace = task_dir / "workspace"
    artifacts = task_dir / "artifacts"
    task_dir.mkdir(parents=True, exist_ok=True)
    workspace.mkdir(parents=True, exist_ok=True)
    artifacts.mkdir(parents=True, exist_ok=True)

    stdout_path = task_dir / "stdout.log"
    stderr_path = task_dir / "stderr.log"
    result_path = task_dir / "result.json"
    timeout_seconds = int(task.get("timeout_seconds", default_timeout))
    args = task.get("args", [])
    if not isinstance(args, list) or not all(isinstance(item, str) for item in args):
        raise ValueError(f"Task {task_id} args must be an array of strings.")

    prepare_task_inputs(task, workspace)

    if isinstance(task.get("code"), str):
        script_path = workspace / "_cloud_task.py"
        script_path.write_text(task["code"], encoding="utf-8")
    else:
        script_path = (PROJECT_ROOT / task["script"]).resolve()
        if not script_path.is_relative_to(PROJECT_ROOT) or not script_path.is_file():
            raise ValueError(f"Task script is missing or outside project: {task['script']}")

    env = os.environ.copy()
    env.update({
        "PYTHONIOENCODING": "utf-8",
        "CLOUD_TASK_ID": task_id,
        "CLOUD_TASK_ATTEMPT": str(attempt),
        "CLOUD_TASK_NAME": task_name,
        "CLOUD_TASK_WORKSPACE": str(workspace),
        "CLOUD_TASK_ARTIFACTS": str(artifacts),
        "CLOUD_SHARED_WORKSPACE": str(OUTPUT_ROOT / "shared"),
        "CLOUD_SANDBOX_HELPERS": str(PROJECT_ROOT / "sandbox"),
        "CLOUD_TASK_START_GATE_EPOCH": str(START_GATE_EPOCH),
    })
    task_env = task.get("env", {})
    if not isinstance(task_env, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in task_env.items()
    ):
        raise ValueError(f"Task {task_id} env must be an object of string values.")
    reserved_env = {
        "PYTHONIOENCODING",
        "CLOUD_TASK_ID", "CLOUD_TASK_ATTEMPT", "CLOUD_TASK_NAME", "CLOUD_TASK_WORKSPACE",
        "CLOUD_TASK_ARTIFACTS", "CLOUD_SHARED_WORKSPACE", "CLOUD_SANDBOX_HELPERS",
        "CLOUD_TASK_START_GATE_EPOCH",
        "SITE_HANDLER_BASE_URL", "SITE_HANDLER_API_KEY", "SITE_HANDLER_TIMEOUT_SECONDS", "CRAZYROUTER_API_KEY",
        "BROWSER_PROFILE_ENCRYPTION_KEY", "GITHUB_TOKEN", "GH_TOKEN",
        "CLOUD_BROWSER_PROFILE_DIR", "CLOUD_BROWSER_PROFILE_OUTPUT_DIR", "CLOUD_BROWSER_PROFILE_LOCK_DIR",
        "CLOUD_BROWSER_PROFILE_IDS", "CLOUD_BROWSER_PROFILE_LOAD_IDS", "CLOUD_BROWSER_PROFILE_SAVE_IDS",
    }
    if reserved_env.intersection(task_env):
        raise ValueError(f"Task {task_id} env cannot override reserved CLOUD_TASK variables.")
    env.update(task_env)
    # Browser profile access is explicitly scoped per task. The directories are
    # supplied by the host dispatcher and live outside the repository checkout.
    try:
        global_profile_ids = json.loads(os.environ.get("CLOUD_BROWSER_PROFILE_IDS", "[]"))
        global_load_ids = json.loads(os.environ.get("CLOUD_BROWSER_PROFILE_LOAD_IDS", "[]"))
        global_save_ids = json.loads(os.environ.get("CLOUD_BROWSER_PROFILE_SAVE_IDS", "[]"))
    except json.JSONDecodeError as exc:
        raise RuntimeError("Host browser profile configuration is not valid JSON.") from exc

    if "browser_profiles" in task:
        profile_config = task.get("browser_profiles") or {}
        load_profile_ids = sorted(set(profile_config.get("load", [])))
        save_profile_ids = sorted(set(profile_config.get("save", [])))
    else:
        # Legacy manifest-level profile list applies to every task.
        load_profile_ids = sorted(set(global_load_ids))
        save_profile_ids = sorted(set(global_save_ids))

    profile_ids = sorted(set(load_profile_ids + save_profile_ids))
    profile_input_dir = os.environ.get("CLOUD_BROWSER_PROFILE_DIR", "")
    profile_output_dir = os.environ.get("CLOUD_BROWSER_PROFILE_OUTPUT_DIR", "")
    profile_lock_dir = os.environ.get("CLOUD_BROWSER_PROFILE_LOCK_DIR", "")
    for reserved_name in (
        "CLOUD_BROWSER_PROFILE_DIR",
        "CLOUD_BROWSER_PROFILE_OUTPUT_DIR",
        "CLOUD_BROWSER_PROFILE_LOCK_DIR",
        "CLOUD_BROWSER_PROFILE_IDS",
        "CLOUD_BROWSER_PROFILE_LOAD_IDS",
        "CLOUD_BROWSER_PROFILE_SAVE_IDS",
    ):
        env.pop(reserved_name, None)
    if profile_ids:
        if not profile_input_dir or not profile_output_dir or not profile_lock_dir:
            raise RuntimeError(
                f"Task {task_id} requested browser profiles but the host dispatcher did not provide profile directories."
            )
        allowed_ids = set(global_profile_ids)
        if not set(profile_ids).issubset(allowed_ids):
            raise RuntimeError(
                f"Task {task_id} requested a browser profile that was not preloaded by the dispatcher."
            )
        env.update({
            "CLOUD_BROWSER_PROFILE_DIR": profile_input_dir,
            "CLOUD_BROWSER_PROFILE_OUTPUT_DIR": profile_output_dir,
            "CLOUD_BROWSER_PROFILE_LOCK_DIR": profile_lock_dir,
            "CLOUD_BROWSER_PROFILE_IDS": json.dumps(profile_ids),
            "CLOUD_BROWSER_PROFILE_LOAD_IDS": json.dumps(load_profile_ids),
            "CLOUD_BROWSER_PROFILE_SAVE_IDS": json.dumps(save_profile_ids),
        })

    # Vault credentials are consumed only by the host-side dispatcher.
    env.pop("BROWSER_PROFILE_ENCRYPTION_KEY", None)
    env.pop("GITHUB_TOKEN", None)
    env.pop("GH_TOKEN", None)
    command = [sys.executable, "-u", str(script_path), *args]
    started_at = utc_now()
    started_clock = time.perf_counter()
    status = "failed"
    exit_code = None
    error = None
    timed_out = False
    process = None
    active_registered = False

    try:
        with stdout_path.open("w", encoding="utf-8", errors="backslashreplace") as stdout_file, \
             stderr_path.open("w", encoding="utf-8", errors="backslashreplace") as stderr_file:
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
            process = subprocess.Popen(
                command,
                cwd=workspace,
                env=env,
                stdout=stdout_file,
                stderr=stderr_file,
                text=True,
                encoding="utf-8",
                errors="backslashreplace",
                creationflags=creationflags,
                start_new_session=(os.name != "nt"),
            )
            with ACTIVE_LOCK:
                ACTIVE_TASKS += 1
                MAX_ACTIVE_TASKS = max(MAX_ACTIVE_TASKS, ACTIVE_TASKS)
                active_at_start = ACTIVE_TASKS
            active_registered = True
            print(f"[START] {task_id}: {task_name} | active={active_at_start}/{ARGS.workers}", flush=True)
            deadline = time.monotonic() + timeout_seconds
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    status = "cancelled"
                    error = "Task was cancelled through the queue API."
                    terminate_process_tree(process)
                    exit_code = process.returncode
                    break

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    status = "timeout"
                    error = f"Task exceeded its {timeout_seconds}-second timeout."
                    terminate_process_tree(process)
                    exit_code = process.returncode
                    break

                try:
                    exit_code = process.wait(timeout=min(0.25, remaining))
                    status = "success" if exit_code == 0 else "failed"
                    if exit_code != 0:
                        error = f"Task process exited with code {exit_code}."
                    break
                except subprocess.TimeoutExpired:
                    continue
    except Exception as exc:
        status = "failed"
        error = f"{type(exc).__name__}: {exc}"
    finally:
        if active_registered:
            with ACTIVE_LOCK:
                ACTIVE_TASKS -= 1

    duration = round(time.perf_counter() - started_clock, 3)
    artifact_files = [
        str(path.relative_to(OUTPUT_ROOT)).replace("\\", "/")
        for path in artifacts.rglob("*")
        if path.is_file()
    ]
    result = {
        "id": task_id,
        "name": task_name,
        "attempt": attempt,
        "status": status,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "timeout_seconds": timeout_seconds,
        "duration_seconds": duration,
        "started_at_utc": started_at,
        "finished_at_utc": utc_now(),
        "command": command,
        "workspace": str(workspace.relative_to(OUTPUT_ROOT)).replace("\\", "/"),
        "stdout": str(stdout_path.relative_to(OUTPUT_ROOT)).replace("\\", "/"),
        "stderr": str(stderr_path.relative_to(OUTPUT_ROOT)).replace("\\", "/"),
        "artifacts": artifact_files,
        "error": error,
    }
    write_json(result_path, result)
    print(f"[{status.upper()}] {task_id}: {duration:.3f}s | exit={exit_code}", flush=True)
    return result


def run_task_with_retries(task: dict, default_timeout: int) -> dict:
    """Run a task with explicit, opt-in retries for selected final statuses."""
    task_id = task["id"]
    max_retries = task.get("max_retries", 0)
    retry_on_status = task.get("retry_on_status", [])

    if max_retries == 0:
        result = run_task(task, default_timeout)
        result["attempts_used"] = 1
        result["max_retries"] = 0
        return result

    history = []
    final_result = None
    for attempt in range(1, max_retries + 2):
        result = run_task(task, default_timeout, attempt=attempt)
        history.append({
            "attempt": attempt,
            "status": result["status"],
            "exit_code": result["exit_code"],
            "duration_seconds": result["duration_seconds"],
            "error": result["error"],
            "stdout": result["stdout"],
            "stderr": result["stderr"],
            "artifacts": result["artifacts"],
        })
        final_result = result

        should_retry = (
            result["status"] in retry_on_status
            and attempt <= max_retries
        )
        if not should_retry:
            break

        delay_seconds = min(2 ** (attempt - 1), 8)
        print(
            f"[RETRY] {task_id}: status={result['status']} "
            f"| next_attempt={attempt + 1}/{max_retries + 1} "
            f"| delay={delay_seconds}s",
            flush=True,
        )
        time.sleep(delay_seconds)

    assert final_result is not None
    final_result["attempts_used"] = len(history)
    final_result["max_retries"] = max_retries
    final_result["attempt_history"] = history
    retry_summary = {
        "id": task_id,
        "attempts_used": len(history),
        "max_retries": max_retries,
        "retry_on_status": retry_on_status,
        "final_status": final_result["status"],
        "attempt_history": history,
    }
    write_json(OUTPUT_ROOT / "tasks" / task_id / "retry-summary.json", retry_summary)
    return final_result


def validate_manifest(manifest: Any) -> list[dict]:
    if not isinstance(manifest, dict) or not isinstance(manifest.get("tasks"), list):
        raise ValueError("Manifest must contain a 'tasks' array.")
    tasks = manifest["tasks"]
    if not tasks:
        raise ValueError("Manifest contains no tasks.")
    ids = set()
    for task in tasks:
        if not isinstance(task, dict):
            raise ValueError("Each task must be a JSON object.")
        task_id = task.get("id")
        if not isinstance(task_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", task_id):
            raise ValueError(f"Invalid task id: {task_id!r}")
        if task_id in ids:
            raise ValueError(f"Duplicate task id: {task_id}")
        ids.add(task_id)
        has_script = isinstance(task.get("script"), str)
        has_code = isinstance(task.get("code"), str)
        if has_script == has_code:
            raise ValueError(f"Task {task_id} must define exactly one of 'script' or inline 'code'.")
        if has_code:
            try:
                compile(task["code"], f"<task:{task_id}>", "exec")
            except SyntaxError as exc:
                raise ValueError(f"Task {task_id} contains invalid inline Python: {exc}") from exc
        max_retries = task.get("max_retries", 0)
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or not 0 <= max_retries <= 3:
            raise ValueError(f"Task {task_id} max_retries must be an integer from 0 to 3.")

        retry_on_status = task.get("retry_on_status", [])
        if (
            not isinstance(retry_on_status, list)
            or not all(isinstance(status, str) for status in retry_on_status)
            or len(retry_on_status) != len(set(retry_on_status))
            or any(status not in {"failed", "timeout"} for status in retry_on_status)
        ):
            raise ValueError(
                f"Task {task_id} retry_on_status must be a unique list containing only 'failed' and/or 'timeout'."
            )
        if max_retries > 0 and not retry_on_status:
            raise ValueError(
                f"Task {task_id} must explicitly set retry_on_status when max_retries is greater than zero."
            )

        browser_profiles = task.get("browser_profiles", {})
        if browser_profiles is None:
            browser_profiles = {}
        if not isinstance(browser_profiles, dict) or set(browser_profiles) - {"load", "save"}:
            raise ValueError(
                f"Task {task_id} browser_profiles must contain only optional 'load' and 'save' arrays."
            )
        for profile_mode in ("load", "save"):
            profile_ids = browser_profiles.get(profile_mode, [])
            if (
                not isinstance(profile_ids, list)
                or not all(isinstance(profile_id, str) for profile_id in profile_ids)
                or len(profile_ids) != len(set(profile_ids))
                or any(
                    not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", profile_id)
                    or profile_id in {".", ".."}
                    for profile_id in profile_ids
                )
            ):
                raise ValueError(
                    f"Task {task_id} browser_profiles.{profile_mode} must contain unique valid profile IDs."
                )

        if "files" in task and not isinstance(task["files"], dict):
            raise ValueError(f"Task {task_id} files must be an object.")
        if "env" in task and (
            not isinstance(task["env"], dict)
            or not all(isinstance(key, str) and isinstance(value, str) for key, value in task["env"].items())
        ):
            raise ValueError(f"Task {task_id} env must be an object of string values.")
    return tasks


def make_markdown(summary: dict) -> str:
    lines = [
        "# Cloud Sandbox Functional Worker",
        "",
        f"- Started: {summary['started_at_utc']}",
        f"- Finished: {summary['finished_at_utc']}",
        f"- Total duration: {summary['total_duration_seconds']} seconds",
        f"- Tasks: {summary['task_count']}",
        f"- Parallel workers requested: {summary['workers_requested']}",
        f"- Maximum simultaneous task processes: {summary['max_simultaneous_tasks']}",
        f"- Successful: {summary['counts']['success']}",
        f"- Failed: {summary['counts']['failed']}",
        f"- Timed out: {summary['counts']['timeout']}",
        "",
        "| Task | Status | Attempts | Duration | Exit | Artifacts |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for item in summary["tasks"]:
        lines.append(
            f"| {item['id']} | {item['status']} | {item.get('attempts_used', 1)} | "
            f"{item['duration_seconds']} s | {item['exit_code']} | {len(item['artifacts'])} |"
        )
    lines.extend(["", "## Details", ""])
    for item in summary["tasks"]:
        lines.append(f"### {item['name']} ({item['id']})")
        if item["error"]:
            lines.append(f"- Error: {item['error']}")
        lines.append(f"- Attempts used: {item.get('attempts_used', 1)}")
        if item.get("attempt_history"):
            for attempt_item in item["attempt_history"]:
                lines.append(
                    f"- Attempt {attempt_item['attempt']}: {attempt_item['status']} "
                    f"(exit {attempt_item['exit_code']}, {attempt_item['duration_seconds']} s)"
                )
        lines.append(f"- Logs: {item['stdout']} and {item['stderr']}")
        if item["artifacts"]:
            lines.append("- Artifacts: " + ", ".join(item["artifacts"]))
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    global ARGS, MAX_ACTIVE_TASKS, START_GATE_EPOCH

    parser = argparse.ArgumentParser(description="Concurrent Cloud Agent task worker")
    parser.add_argument("--manifest", default="sandbox/functional-tasks.json")
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    ARGS = parser.parse_args()

    if not 1 <= ARGS.workers <= 32:
        parser.error("--workers must be between 1 and 32.")
    if not 5 <= ARGS.timeout_seconds <= 1800:
        parser.error("--timeout-seconds must be between 5 and 1800.")

    manifest_path = (PROJECT_ROOT / ARGS.manifest).resolve()
    if not manifest_path.is_relative_to(PROJECT_ROOT) or not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest not found inside project: {ARGS.manifest}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    tasks = validate_manifest(manifest)

    if OUTPUT_ROOT.exists():
        shutil.rmtree(OUTPUT_ROOT)
    OUTPUT_ROOT.mkdir(parents=True)
    (OUTPUT_ROOT / "shared").mkdir()
    started_at = utc_now()
    started_clock = time.perf_counter()

    print("=" * 72)
    print("CLOUD SANDBOX FUNCTIONAL WORKER START")
    print(f"Tasks: {len(tasks)} | workers: {ARGS.workers} | timeout: {ARGS.timeout_seconds}s")
    print(f"Python: {sys.version.split()[0]} | OS: {sys.platform}")
    print("=" * 72)

    results = []
    # Keep the first worker wave alive until every requested process has been created.
    # This makes the measured concurrency reflect real simultaneous child processes.
    START_GATE_EPOCH = time.time() + 6.0
    print(f"Coordinated process start gate: {START_GATE_EPOCH:.3f} (Unix epoch)", flush=True)

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=min(ARGS.workers, len(tasks)),
        thread_name_prefix="sandbox-task",
    ) as executor:
        futures = {
            executor.submit(run_task_with_retries, task, ARGS.timeout_seconds): task
            for task in tasks
        }
        for future in concurrent.futures.as_completed(futures):
            task = futures[future]
            try:
                results.append(future.result())
            except Exception as exc:
                results.append({
                    "id": task.get("id", "invalid"),
                    "name": task.get("name", task.get("id", "invalid")),
                    "status": "failed",
                    "exit_code": None,
                    "timed_out": False,
                    "timeout_seconds": ARGS.timeout_seconds,
                    "duration_seconds": 0,
                    "started_at_utc": None,
                    "finished_at_utc": utc_now(),
                    "command": [],
                    "workspace": "",
                    "stdout": "",
                    "stderr": "",
                    "artifacts": [],
                    "error": f"{type(exc).__name__}: {exc}",
                })
                print(f"[FAILED] {task.get('id', 'unknown')}: {exc}", flush=True)

    results.sort(key=lambda item: next(
        (index for index, task in enumerate(tasks) if task["id"] == item["id"]),
        len(tasks),
    ))
    elapsed = round(time.perf_counter() - started_clock, 3)
    counts = {
        "success": sum(item["status"] == "success" for item in results),
        "failed": sum(item["status"] == "failed" for item in results),
        "timeout": sum(item["status"] == "timeout" for item in results),
    }
    summary = {
        "status": "success" if counts["failed"] == 0 and counts["timeout"] == 0 else "failed",
        "started_at_utc": started_at,
        "finished_at_utc": utc_now(),
        "total_duration_seconds": elapsed,
        "task_count": len(tasks),
        "workers_requested": ARGS.workers,
        "max_simultaneous_tasks": MAX_ACTIVE_TASKS,
        "counts": counts,
        "tasks": results,
    }
    write_json(OUTPUT_ROOT / "summary.json", summary)
    (OUTPUT_ROOT / "summary.md").write_text(make_markdown(summary), encoding="utf-8")

    print("=" * 72)
    print(f"TOTAL: {elapsed}s | {counts} | max simultaneous={MAX_ACTIVE_TASKS}")
    print(f"SUMMARY: {OUTPUT_ROOT / 'summary.md'}")
    print("CLOUD_SANDBOX_WORKER=" + summary["status"].upper())
    print("=" * 72)
    return 0 if summary["status"] == "success" else 1


if __name__ == "__main__":
    raise SystemExit(main())
