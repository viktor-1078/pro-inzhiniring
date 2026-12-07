from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
INBOX_ROOT = (PROJECT_ROOT / "inbox").resolve()
UPLOADS_ROOT = (PROJECT_ROOT / "uploads").resolve()
INPUT_ROOT = PROJECT_ROOT / "cloud-sandbox-inputs"
OUTPUT_ROOT = PROJECT_ROOT / "cloud-sandbox-output"
WORKER_SCRIPT = PROJECT_ROOT / "sandbox" / "worker.py"
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_TOTAL_UPLOAD_BYTES = 200 * 1024 * 1024


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def checked_inbox_path(value: str) -> Path:
    relative = PurePosixPath(value.replace("\\", "/"))
    if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
        raise ValueError(f"Manifest path must be a safe relative path: {value!r}")
    if not relative.parts or relative.parts[0] != "inbox" or relative.suffix.lower() != ".json":
        raise ValueError(f"Only JSON manifests inside inbox/ may be executed: {value!r}")
    path = (PROJECT_ROOT / Path(*relative.parts)).resolve()
    if not path.is_relative_to(INBOX_ROOT):
        raise ValueError(f"Manifest path escapes inbox/: {value!r}")
    if not path.is_file():
        raise FileNotFoundError(f"Manifest file does not exist: {value}")
    return path


def changed_manifests() -> list[str]:
    head = os.environ.get("GITHUB_SHA") or subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=PROJECT_ROOT, check=True,
        capture_output=True, text=True, encoding="utf-8"
    ).stdout.strip()
    before = os.environ.get("GITHUB_EVENT_BEFORE", "").strip()

    if before and set(before) != {"0"}:
        command = ["git", "diff", "--name-only", "--diff-filter=AM", before, head, "--", "inbox"]
    else:
        command = [
            "git", "diff-tree", "--root", "--no-commit-id", "--name-only",
            "-r", "--diff-filter=AM", head, "--", "inbox"
        ]

    completed = subprocess.run(
        command, cwd=PROJECT_ROOT, check=True, capture_output=True,
        text=True, encoding="utf-8"
    )
    paths = []
    for line in completed.stdout.splitlines():
        candidate = line.strip().replace("\\", "/")
        if candidate.startswith("inbox/") and candidate.lower().endswith(".json"):
            paths.append(candidate)
    return sorted(set(paths))


def load_manifest(path: Path, uploaded_total: list[int]) -> tuple[list[dict], int, int, str, list[str]]:
    size = path.stat().st_size
    if size > MAX_MANIFEST_BYTES:
        raise ValueError(f"Manifest exceeds {MAX_MANIFEST_BYTES} bytes: {path.relative_to(PROJECT_ROOT)}")
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(payload, dict) or payload.get("version") != 1:
        raise ValueError(f"Manifest must be an object with version=1: {path.relative_to(PROJECT_ROOT)}")
    tasks = payload.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        raise ValueError(f"Manifest must contain a non-empty tasks array: {path.relative_to(PROJECT_ROOT)}")

    workers = payload.get("workers", 32)
    timeout = payload.get("timeout_seconds", 180)
    if isinstance(workers, bool) or not isinstance(workers, int) or not 1 <= workers <= 32:
        raise ValueError(f"workers must be an integer from 1 to 32: {path.relative_to(PROJECT_ROOT)}")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 5 <= timeout <= 1800:
        raise ValueError(f"timeout_seconds must be an integer from 5 to 1800: {path.relative_to(PROJECT_ROOT)}")

    manifest_name = payload.get("name") or path.stem
    if not isinstance(manifest_name, str):
        raise ValueError(f"Manifest name must be a string: {path.relative_to(PROJECT_ROOT)}")

    browser_profiles = payload.get("browser_profiles", [])
    if (
        not isinstance(browser_profiles, list)
        or len(browser_profiles) > 32
        or not all(
            isinstance(profile_id, str)
            and re.fullmatch(r"[A-Za-z0-9._-]{1,80}", profile_id)
            and profile_id not in {".", ".."}
            for profile_id in browser_profiles
        )
        or len(browser_profiles) != len(set(browser_profiles))
    ):
        raise ValueError(
            f"browser_profiles must be an array of up to 32 unique profile IDs: {path.relative_to(PROJECT_ROOT)}"
        )

    normalized_tasks = []
    for source_task in tasks:
        if not isinstance(source_task, dict):
            raise ValueError(f"Each task in {path.name} must be an object.")
        task = dict(source_task)
        task_id = task.get("id")
        if not isinstance(task_id, str) or not task_id:
            raise ValueError(f"Each task in {path.name} must have a non-empty id.")
        task.setdefault("name", f"{manifest_name}: {task_id}")
        task.setdefault("timeout_seconds", timeout)

        files = task.get("files", {})
        if not isinstance(files, dict):
            raise ValueError(f"Task {task_id} files must be an object.")
        normalized_files = {}
        for destination, specification in files.items():
            if isinstance(specification, dict) and "repository_path" in specification:
                source_value = specification["repository_path"]
                if not isinstance(source_value, str):
                    raise ValueError(f"repository_path for {task_id}/{destination} must be a string.")
                relative = PurePosixPath(source_value.replace("\\", "/"))
                if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
                    raise ValueError(f"Unsafe uploads path: {source_value!r}")
                if not relative.parts or relative.parts[0] != "uploads":
                    raise ValueError("repository_path may reference files only inside uploads/.")
                source_path = (PROJECT_ROOT / Path(*relative.parts)).resolve()
                if not source_path.is_relative_to(UPLOADS_ROOT) or not source_path.is_file():
                    raise FileNotFoundError(f"Uploaded input file is missing or outside uploads/: {source_value}")
                file_size = source_path.stat().st_size
                if file_size > MAX_FILE_BYTES:
                    raise ValueError(f"Input file exceeds {MAX_FILE_BYTES} bytes: {source_value}")
                uploaded_total[0] += file_size
                if uploaded_total[0] > MAX_TOTAL_UPLOAD_BYTES:
                    raise ValueError(f"Total repository input files exceed {MAX_TOTAL_UPLOAD_BYTES} bytes.")
                normalized_files[destination] = {
                    "runner_path": source_path.relative_to(PROJECT_ROOT).as_posix()
                }
            else:
                normalized_files[destination] = specification
        if files:
            task["files"] = normalized_files
        normalized_tasks.append(task)

    return normalized_tasks, workers, timeout, manifest_name, browser_profiles




def prepare_browser_profiles(
    profile_ids: list[str],
    load_profile_ids: list[str],
    save_profile_ids: list[str],
) -> dict[str, Any]:
    """Snapshot selected encrypted profiles into RUNNER_TEMP, outside the checkout."""
    key = os.environ.get("BROWSER_PROFILE_ENCRYPTION_KEY", "")
    token = os.environ.get("GITHUB_TOKEN", "")
    if not key:
        raise RuntimeError(
            "browser_profiles were requested but repository secret "
            "BROWSER_PROFILE_ENCRYPTION_KEY is not configured."
        )
    if not token:
        raise RuntimeError("GITHUB_TOKEN is required to load encrypted browser profiles.")

    runner_temp = Path(os.environ.get("RUNNER_TEMP", str(Path.cwd().parent / "_temp"))).resolve()
    root = runner_temp / "cloud-sandbox-browser-profiles" / os.environ.get("GITHUB_RUN_ID", "local")
    loaded_dir = root / "loaded"
    output_dir = root / "updated"
    loaded_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        from browser_profile_repository import GitHubBrowserProfileRepository

        repository = GitHubBrowserProfileRepository(
            repository=os.environ.get("GITHUB_REPOSITORY"),
            token=token,
            api_base=os.environ.get("BROWSER_PROFILE_API_BASE", "https://api.github.com"),
            allow_http_loopback_for_tests=os.environ.get("BROWSER_PROFILE_ALLOW_HTTP_TEST") == "1",
        )
        loaded = []
        new_profiles = []
        lock_dir = root / "locks"
        lock_dir.mkdir(parents=True, exist_ok=True)
        for profile_id in profile_ids:
            if profile_id in load_profile_ids:
                destination = loaded_dir / f"{profile_id}.json"
                result = repository.load_profile(profile_id, destination, encoded_key=key)
                exists = result is not None
                if exists:
                    loaded.append(profile_id)
            else:
                # A save-only profile records the current Git blob SHA without
                # decrypting its cookies into a task-visible directory.
                exists = repository.snapshot_profile(profile_id)
            if not exists:
                new_profiles.append(profile_id)

        return {
            "repository": repository,
            "key": key,
            "root": root,
            "loaded_dir": loaded_dir,
            "output_dir": output_dir,
            "lock_dir": lock_dir,
            "requested": profile_ids,
            "load_requested": load_profile_ids,
            "save_requested": save_profile_ids,
            "loaded": loaded,
            "new": new_profiles,
            "saved": [],
        }
    except Exception:
        shutil.rmtree(root, ignore_errors=True)
        raise


def persist_browser_profiles(
    context: dict[str, Any],
    *,
    execution_succeeded: bool,
) -> dict[str, Any]:
    """Encrypt and push only explicitly requested profile states after a successful run."""
    output_dir: Path = context["output_dir"]
    saved = []
    errors = []

    try:
        if not execution_succeeded:
            return {
                "status": "skipped",
                "requested": context.get("requested", []),
                "loaded": context.get("loaded", []),
                "initialized_new": context.get("new", []),
                "saved": [],
                "reason": "task execution did not finish successfully",
            }

        repository = context["repository"]
        key = context["key"]
        for profile_id in context.get("save_requested", []):
            state_file = output_dir / f"{profile_id}.json"
            if not state_file.is_file():
                continue
            try:
                commit = repository.save_profile(profile_id, state_file, encoded_key=key)
                saved.append({"profile_id": profile_id, "commit": commit})
            except Exception as exc:
                errors.append({
                    "profile_id": profile_id,
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                })
            finally:
                state_file.unlink(missing_ok=True)

        report = {
            "status": "success" if not errors else "failed",
            "requested": context.get("requested", []),
            "loaded": context.get("loaded", []),
            "initialized_new": context.get("new", []),
            "saved": saved,
            "errors": errors,
        }
        if errors:
            raise RuntimeError(
                "Could not persist one or more encrypted browser profiles: "
                + "; ".join(f"{item['profile_id']}: {item['error']}" for item in errors)
            )
        return report
    finally:
        # Plaintext browser states are outside checkout and erased after the run.
        shutil.rmtree(context["root"], ignore_errors=True)

def main() -> int:
    parser = argparse.ArgumentParser(description="Dispatch manifests submitted through the GitHub inbox.")
    parser.add_argument("--manifest", help="Optional explicit inbox manifest path (used by manual workflow dispatch).")
    args = parser.parse_args()

    try:
        explicit = args.manifest or os.environ.get("DISPATCH_MANIFEST", "").strip()
        names = [explicit] if explicit else changed_manifests()
        if not names:
            OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
            skipped = {
                "status": "skipped",
                "reason": "This push did not add or modify any JSON task manifest inside inbox/.",
                "source_commit": os.environ.get("GITHUB_SHA"),
                "run_id": os.environ.get("GITHUB_RUN_ID"),
                "task_count": 0,
            }
            write_json(OUTPUT_ROOT / "dispatch.json", skipped)
            print("CLOUD_SANDBOX_INBOX_DISPATCH=SKIPPED")
            print(json.dumps(skipped, ensure_ascii=False, indent=2), flush=True)
            return 0
        manifests = [checked_inbox_path(name) for name in names]

        all_tasks: list[dict] = []
        root_browser_profiles: list[str] = []
        task_profile_load_ids: set[str] = set()
        task_profile_save_ids: set[str] = set()
        requested_workers = 1
        default_timeout = 180
        uploaded_total = [0]
        manifest_summaries = []

        for path in manifests:
            tasks, workers, timeout, name, browser_profiles = load_manifest(path, uploaded_total)
            requested_workers = max(requested_workers, workers)
            default_timeout = max(default_timeout, timeout)
            all_tasks.extend(tasks)
            root_browser_profiles.extend(browser_profiles)
            for task in tasks:
                profile_config = task.get("browser_profiles", {}) or {}
                task_profile_load_ids.update(profile_config.get("load", []))
                task_profile_save_ids.update(profile_config.get("save", []))
            manifest_summaries.append({
                "path": str(path.relative_to(PROJECT_ROOT)).replace("\\", "/"),
                "name": name,
                "task_count": len(tasks),
            })

        import worker as sandbox_worker
        sandbox_worker.validate_manifest({"tasks": all_tasks})
        actual_workers = min(requested_workers, len(all_tasks))
        INPUT_ROOT.mkdir(parents=True, exist_ok=True)
        normalized_manifest = INPUT_ROOT / "combined-manifest.json"
        # Root-level browser_profiles is kept as a shorthand meaning load+save.
        root_profiles = set(root_browser_profiles)
        profile_load_ids = sorted(root_profiles | task_profile_load_ids)
        profile_save_ids = sorted(root_profiles | task_profile_save_ids)
        all_browser_profiles = sorted(set(profile_load_ids + profile_save_ids))
        write_json(normalized_manifest, {
            "version": 1,
            "tasks": all_tasks,
            "browser_profiles": sorted(root_profiles),
        })

        metadata = {
            "status": "running",
            "source_commit": os.environ.get("GITHUB_SHA"),
            "run_id": os.environ.get("GITHUB_RUN_ID"),
            "manifests": manifest_summaries,
            "task_count": len(all_tasks),
            "workers_requested": requested_workers,
            "workers_used": actual_workers,
            "default_timeout_seconds": default_timeout,
            "repository_input_bytes": uploaded_total[0],
        }
        print("CLOUD_SANDBOX_DISPATCH_ACCEPTED")
        print(json.dumps(metadata, ensure_ascii=False, indent=2), flush=True)

        profile_context = None
        worker_env = os.environ.copy()
        try:
            if all_browser_profiles:
                profile_context = prepare_browser_profiles(
                    all_browser_profiles,
                    profile_load_ids,
                    profile_save_ids,
                )
                worker_env.update({
                    "CLOUD_BROWSER_PROFILE_DIR": str(profile_context["loaded_dir"]),
                    "CLOUD_BROWSER_PROFILE_OUTPUT_DIR": str(profile_context["output_dir"]),
                    "CLOUD_BROWSER_PROFILE_LOCK_DIR": str(profile_context["lock_dir"]),
                    "CLOUD_BROWSER_PROFILE_IDS": json.dumps(all_browser_profiles),
                    "CLOUD_BROWSER_PROFILE_LOAD_IDS": json.dumps(profile_load_ids),
                    "CLOUD_BROWSER_PROFILE_SAVE_IDS": json.dumps(profile_save_ids),
                })

            # Host-side API credentials must never reach the user task process.
            worker_env.pop("BROWSER_PROFILE_ENCRYPTION_KEY", None)
            worker_env.pop("GITHUB_TOKEN", None)
            worker_env.pop("GH_TOKEN", None)

            completed = subprocess.run(
                [
                    sys.executable, "-u", str(WORKER_SCRIPT),
                    "--manifest", str(normalized_manifest.relative_to(PROJECT_ROOT)).replace("\\", "/"),
                    "--workers", str(actual_workers),
                    "--timeout-seconds", str(default_timeout),
                ],
                cwd=PROJECT_ROOT,
                env=worker_env,
                check=False,
            )
        finally:
            if profile_context is not None:
                profile_report = persist_browser_profiles(
                    profile_context,
                    execution_succeeded=(completed.returncode == 0) if "completed" in locals() else False,
                )
                metadata["browser_profiles"] = profile_report

        metadata["status"] = "success" if completed.returncode == 0 else "failed"
        metadata["worker_exit_code"] = completed.returncode
        metadata["finished"] = True
        write_json(OUTPUT_ROOT / "dispatch.json", metadata)
        print(f"CLOUD_SANDBOX_INBOX_DISPATCH={metadata['status'].upper()}", flush=True)
        return completed.returncode

    except Exception as exc:
        OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
        failure = {
            "status": "failed",
            "error_type": type(exc).__name__,
            "error": str(exc),
            "source_commit": os.environ.get("GITHUB_SHA"),
            "run_id": os.environ.get("GITHUB_RUN_ID"),
        }
        write_json(OUTPUT_ROOT / "dispatch-error.json", failure)
        print("CLOUD_SANDBOX_INBOX_DISPATCH=FAILED", flush=True)
        print(json.dumps(failure, ensure_ascii=False, indent=2), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
