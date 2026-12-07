from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONTROLS_ROOT = (PROJECT_ROOT / "controls").resolve()
OUTPUT_ROOT = PROJECT_ROOT / "control-output"
API_BASE = "https://api.github.com"
API_VERSION = "2022-11-28"
EXPECTED_WORKFLOW = ".github/workflows/cloud-sandbox-dispatch.yml"


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def changed_control_files() -> list[str]:
    head = os.environ.get("GITHUB_SHA") or subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=PROJECT_ROOT, check=True,
        capture_output=True, text=True, encoding="utf-8"
    ).stdout.strip()
    before = os.environ.get("GITHUB_EVENT_BEFORE", "").strip()
    if before and set(before) != {"0"}:
        command = ["git", "diff", "--name-only", "--diff-filter=AM", before, head, "--", "controls"]
    else:
        command = [
            "git", "diff-tree", "--root", "--no-commit-id", "--name-only",
            "-r", "--diff-filter=AM", head, "--", "controls"
        ]
    result = subprocess.run(
        command, cwd=PROJECT_ROOT, check=True, capture_output=True,
        text=True, encoding="utf-8"
    )
    paths = []
    for line in result.stdout.splitlines():
        candidate = line.strip().replace("\\", "/")
        if candidate.startswith("controls/") and candidate.lower().endswith(".json"):
            paths.append(candidate)
    return sorted(set(paths))


def checked_path(value: str) -> Path:
    relative = PurePosixPath(value.replace("\\", "/"))
    if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
        raise ValueError(f"Unsafe control file path: {value!r}")
    if not relative.parts or relative.parts[0] != "controls" or relative.suffix.lower() != ".json":
        raise ValueError(f"Only JSON control files inside controls/ may be processed: {value!r}")
    path = (PROJECT_ROOT / Path(*relative.parts)).resolve()
    if not path.is_relative_to(CONTROLS_ROOT) or not path.is_file():
        raise FileNotFoundError(f"Control file is missing or outside controls/: {value}")
    if path.stat().st_size > 64 * 1024:
        raise ValueError(f"Control file exceeds 64 KiB: {value}")
    return path


def github_request(method: str, url: str, token: str) -> tuple[int, dict]:
    request = urllib.request.Request(
        url,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "CloudSandboxControl/1.0",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
            return response.status, json.loads(raw.decode("utf-8")) if raw else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"GitHub API returned HTTP {exc.code}: {body[:2000]}") from exc


def process_control(path: Path, token: str, repository: str, current_run_id: str) -> dict:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(payload, dict) or payload.get("version") != 1:
        raise ValueError(f"{path.name}: expected a JSON object with version=1.")
    if payload.get("action") != "cancel":
        raise ValueError(f"{path.name}: only action='cancel' is supported.")

    target_value = payload.get("run_id")
    if isinstance(target_value, bool) or not str(target_value).isdigit():
        raise ValueError(f"{path.name}: run_id must be a positive numeric GitHub Actions run ID.")
    target_run_id = str(target_value)
    if target_run_id == current_run_id:
        raise ValueError("A control workflow cannot cancel itself.")
    if not payload.get("reason"):
        reason = "Cancellation requested through the GitHub controls inbox."
    else:
        reason = str(payload["reason"])[:500]

    run_url = f"{API_BASE}/repos/{repository}/actions/runs/{target_run_id}"
    _, run = github_request("GET", run_url, token)

    workflow_path = run.get("path")
    if workflow_path != EXPECTED_WORKFLOW:
        raise ValueError(
            f"Run {target_run_id} belongs to {workflow_path!r}, not the sandbox dispatch workflow."
        )

    initial_status = run.get("status")
    if initial_status == "completed":
        return {
            "control_file": str(path.relative_to(PROJECT_ROOT)).replace("\\", "/"),
            "action": "cancel",
            "target_run_id": target_run_id,
            "target_status_before": initial_status,
            "result": "already_completed",
            "conclusion": run.get("conclusion"),
            "reason": reason,
        }

    if initial_status not in {"queued", "in_progress", "waiting", "pending"}:
        raise ValueError(f"Run {target_run_id} has unsupported status {initial_status!r}.")

    status_code, response = github_request("POST", run_url + "/cancel", token)
    return {
        "control_file": str(path.relative_to(PROJECT_ROOT)).replace("\\", "/"),
        "action": "cancel",
        "target_run_id": target_run_id,
        "target_status_before": initial_status,
        "result": "cancel_requested",
        "http_status": status_code,
        "api_response": response,
        "reason": reason,
    }


def main() -> int:
    repository = os.environ.get("GITHUB_REPOSITORY")
    token = os.environ.get("GITHUB_TOKEN")
    current_run_id = os.environ.get("GITHUB_RUN_ID", "")
    if not repository or not token or not current_run_id:
        raise RuntimeError("GITHUB_REPOSITORY, GITHUB_TOKEN and GITHUB_RUN_ID are required.")

    names = changed_control_files()
    if not names:
        report = {
            "status": "skipped",
            "reason": "This push did not add or modify any JSON control file inside controls/.",
            "results": [],
        }
        write_json(OUTPUT_ROOT / "control-results.json", report)
        print("CLOUD_SANDBOX_CONTROL=SKIPPED", flush=True)
        print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
        return 0

    results = []
    errors = []
    for name in names:
        try:
            path = checked_path(name)
            results.append(process_control(path, token, repository, current_run_id))
        except Exception as exc:
            errors.append({
                "control_file": name,
                "error_type": type(exc).__name__,
                "error": str(exc),
            })

    report = {
        "status": "success" if not errors else "failed",
        "repository": repository,
        "control_run_id": current_run_id,
        "results": results,
        "errors": errors,
    }
    write_json(OUTPUT_ROOT / "control-results.json", report)
    print("CLOUD_SANDBOX_CONTROL=" + report["status"].upper(), flush=True)
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
    return 0 if not errors else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
        failure = {
            "status": "failed",
            "error_type": type(exc).__name__,
            "error": str(exc),
        }
        write_json(OUTPUT_ROOT / "control-error.json", failure)
        print("CLOUD_SANDBOX_CONTROL=FAILED", file=sys.stderr, flush=True)
        print(json.dumps(failure, ensure_ascii=False, indent=2), file=sys.stderr, flush=True)
        raise
