from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = PROJECT_ROOT / "cloud-sandbox-output"
PUBLISH_ROOT = PROJECT_ROOT / "persistent-results"
MAX_SINGLE_FILE_BYTES = 45 * 1024 * 1024
MAX_RUN_TOTAL_BYTES = 200 * 1024 * 1024


def run_git(*args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=PROJECT_ROOT,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return completed.stdout.strip()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def main() -> int:
    repository = os.environ.get("GITHUB_REPOSITORY", "unknown/unknown")
    run_id = os.environ.get("GITHUB_RUN_ID")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    source_commit = os.environ.get("GITHUB_SHA")
    execution_step_outcome = os.environ.get("CLOUD_SANDBOX_EXECUTION_OUTCOME", "unknown")
    if not run_id or not run_id.isdigit() or not attempt.isdigit():
        raise RuntimeError("GITHUB_RUN_ID and GITHUB_RUN_ATTEMPT must be numeric.")

    branch = f"sandbox-results/run-{run_id}-attempt-{attempt}"

    # Create result branches from the latest main, not from the source commit
    # checked out by this workflow. The inbox commit may be older than main
    # by the time the result publisher runs; branching from that old commit
    # can make GitHub treat already-merged workflow-file changes as a new
    # workflow update and reject the push for missing workflow permission.
    run_git("fetch", "origin", "main")
    run_git("switch", "--create", branch, "origin/main")

    destination = PUBLISH_ROOT / run_id
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True, exist_ok=True)

    if not SOURCE_ROOT.is_dir():
        SOURCE_ROOT.mkdir(parents=True, exist_ok=True)
        write_json(SOURCE_ROOT / "dispatch-runtime-missing.json", {
            "status": "missing",
            "message": "The workflow did not create cloud-sandbox-output before result publication.",
        })

    persisted = []
    artifact_only = []
    excluded_sensitive_files = []
    total_persisted = 0

    sensitive_path_markers = {
        "browser-profile-states",
        "browser-profile-state",
        "profile-states",
        "profile-state",
        "storage-states",
        "auth-states",
    }
    sensitive_file_prefixes = ("storage-state", "auth-state")

    for source in sorted(SOURCE_ROOT.rglob("*")):
        if not source.is_file() or source.is_symlink():
            continue
        relative = source.relative_to(SOURCE_ROOT)
        size = source.stat().st_size
        checksum = sha256_file(source)
        item = {
            "path": relative.as_posix(),
            "size_bytes": size,
            "sha256": checksum,
        }

        lower_parts = {part.lower() for part in relative.parts}
        lower_name = source.name.lower()
        if lower_parts.intersection(sensitive_path_markers) or lower_name.startswith(sensitive_file_prefixes):
            excluded_sensitive_files.append({
                **item,
                "reason": "browser_storage_state_requires_encryption",
            })
            continue

        reason = None
        if size > MAX_SINGLE_FILE_BYTES:
            reason = "single_file_exceeds_45_mib"
        elif total_persisted + size > MAX_RUN_TOTAL_BYTES:
            reason = "run_total_exceeds_200_mib"
        
        if reason:
            artifact_only.append({**item, "reason": reason})
            continue

        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        persisted.append(item)
        total_persisted += size

    execution_status = None
    execution_status_source = None
    for candidate in (SOURCE_ROOT / "dispatch.json", SOURCE_ROOT / "summary.json", SOURCE_ROOT / "dispatch-error.json"):
        if candidate.is_file():
            try:
                candidate_payload = json.loads(candidate.read_text(encoding="utf-8-sig"))
                candidate_status = candidate_payload.get("status")
                if isinstance(candidate_status, str):
                    execution_status = candidate_status
                    execution_status_source = candidate.name
                    break
            except (OSError, json.JSONDecodeError):
                continue

    if execution_step_outcome == "cancelled":
        execution_status = "cancelled"
    elif execution_step_outcome == "failure" and execution_status in {None, "success"}:
        execution_status = "failed"
    elif execution_status is None:
        execution_status = "report_missing" if execution_step_outcome == "success" else execution_step_outcome

    run_state = {
        "run_id": run_id,
        "run_attempt": int(attempt),
        "execution_status": execution_status,
        "execute_step_outcome": execution_step_outcome,
        "status_source": execution_status_source,
        "summary_available": (SOURCE_ROOT / "summary.md").is_file(),
        "dispatch_report_available": (SOURCE_ROOT / "dispatch.json").is_file(),
        "source_commit": source_commit,
    }
    write_json(destination / "RUN_STATE.json", run_state)

    metadata = {
        "status": "published",
        "execution_status": execution_status,
        "execute_step_outcome": execution_step_outcome,
        "repository": repository,
        "run_id": run_id,
        "run_attempt": int(attempt),
        "source_commit": source_commit,
        "results_branch": branch,
        "published_at_utc": datetime.now(timezone.utc).isoformat(),
        "persisted_file_count": len(persisted),
        "persisted_bytes": total_persisted,
        "artifact_only_file_count": len(artifact_only),
        "artifact_only_files": artifact_only,
        "excluded_sensitive_file_count": len(excluded_sensitive_files),
        "excluded_sensitive_files": excluded_sensitive_files,
        "persisted_files": persisted,
        "actions_artifact": f"cloud-sandbox-task-results-{run_id}",
    }
    write_json(destination / "PERSISTENCE_MANIFEST.json", metadata)

    readme = [
        f"# Persistent sandbox results — run {run_id}",
        "",
        f"- Source commit: `{source_commit}`",
        f"- Workflow attempt: {attempt}",
        f"- Results branch: `{branch}`",
        f"- Execution status: {execution_status}",
        f"- Files persisted: {len(persisted)}",
        f"- Persisted size: {total_persisted} bytes",
        f"- Files available only in the Actions Artifact: {len(artifact_only)}",
        f"- Browser storage-state files excluded pending encryption: {len(excluded_sensitive_files)}",
        "",
        "See `RUN_STATE.json` for execution outcome and `PERSISTENCE_MANIFEST.json` for paths, sizes, SHA-256 checksums, artifact-only files and sensitive files excluded pending encryption.",
        "",
        "The separate GitHub Actions Artifact is also retained for up to 90 days, subject to repository retention settings.",
    ]
    (destination / "README.md").write_text("\n".join(readme) + "\n", encoding="utf-8")

    run_git("config", "user.name", "github-actions[bot]")
    run_git("config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    run_git("add", "--all", f"persistent-results/{run_id}")
    run_git(
        "commit",
        "-m",
        f"Persist sandbox results for workflow run {run_id} attempt {attempt}",
    )
    run_git("push", "origin", f"HEAD:refs/heads/{branch}")

    print(f"PERSISTENT_RESULTS_BRANCH={branch}", flush=True)
    print(f"PERSISTENT_RESULTS_PATH=persistent-results/{run_id}/", flush=True)
    print(f"PERSISTED_FILES={len(persisted)}", flush=True)
    print(f"PERSISTED_BYTES={total_persisted}", flush=True)
    print(f"ARTIFACT_ONLY_FILES={len(artifact_only)}", flush=True)
    print(f"SENSITIVE_PROFILE_FILES_EXCLUDED={len(excluded_sensitive_files)}", flush=True)
    print("CLOUD_SANDBOX_RESULTS_PERSISTENCE=SUCCESS", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as exc:
        print("CLOUD_SANDBOX_RESULTS_PERSISTENCE=FAILED", file=sys.stderr, flush=True)
        print(exc.stderr or str(exc), file=sys.stderr, flush=True)
        raise
    except Exception as exc:
        print("CLOUD_SANDBOX_RESULTS_PERSISTENCE=FAILED", file=sys.stderr, flush=True)
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        raise
