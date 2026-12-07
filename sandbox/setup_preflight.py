from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ROOT = ROOT / "site-handler"

REQUIRED_FILES = (
    ".gitignore",
    "README.md",
    "CHATGPT_INSTRUCTIONS.md",
    "docs/TEMPLATE_SETUP_RU.md",
    ".github/workflows/cloud-sandbox-dispatch.yml",
    ".github/workflows/cloud-sandbox-control.yml",
    ".github/workflows/cloud-sandbox-setup-check.yml",
    "sandbox/dispatch_worker.py",
    "sandbox/worker.py",
    "sandbox/publish_results.py",
    "sandbox/control_worker.py",
    "sandbox/queue_server.py",
    "sandbox/queue_client.py",
    "sandbox/queue_store.py",
    "sandbox/site_handler.py",
    "sandbox/site_handler_package.py",
    "sandbox/tasks/site_handler_preflight.py",
    "site-handler/manifest.json",
    "site-handler/handler/handler.php",
    "site-handler/handler/handler_security.php",
    "site-handler/updater/updater.php",
)

REQUIRED_DIRECTORIES = (
    ".github/workflows",
    "sandbox",
    "sandbox/tasks",
    "site-handler",
    "inbox",
    "uploads",
    "controls",
)

REQUIRED_HANDLER_FILES = {
    "cloud-agent/handler.php",
    "cloud-agent/handler_security.php",
    "cloud-agent/updater.php",
}

MANIFEST_FILES = (
    "sandbox/dynamic-tasks.json",
    "sandbox/functional-tasks.json",
    "site-handler/manifest.json",
)


def add_check(checks: list[dict[str, Any]], name: str, ok: bool, detail: str) -> None:
    checks.append({"name": name, "status": "passed" if ok else "failed", "detail": detail})


def safe_package_path(raw: str) -> Path:
    relative = PurePosixPath(raw.replace("\\", "/"))
    if relative.is_absolute() or not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
        raise ValueError(f"unsafe package path: {raw!r}")
    candidate = (PACKAGE_ROOT / Path(*relative.parts)).resolve()
    if not candidate.is_relative_to(PACKAGE_ROOT.resolve()):
        raise ValueError(f"package path escapes site-handler/: {raw!r}")
    return candidate


def main() -> int:
    checks: list[dict[str, Any]] = []
    errors: list[str] = []

    missing_files = [path for path in REQUIRED_FILES if not (ROOT / path).is_file()]
    missing_directories = [path for path in REQUIRED_DIRECTORIES if not (ROOT / path).is_dir()]
    add_check(
        checks,
        "repository_layout",
        not missing_files and not missing_directories,
        f"missing_files={missing_files}; missing_directories={missing_directories}",
    )
    if missing_files or missing_directories:
        errors.append("The repository is missing required Cloud Sandbox files or directories.")

    gitignore_path = ROOT / ".gitignore"
    gitignore = gitignore_path.read_text(encoding="utf-8") if gitignore_path.is_file() else ""
    ignore_rules_ok = (
        "config/db.php" in gitignore
        and ".env" in gitignore
        and "cloud-sandbox-output/" in gitignore
    )
    add_check(
        checks,
        "secret_and_runtime_ignore_rules",
        ignore_rules_ok,
        "Checks that site database config, environment files and temporary output are ignored by Git.",
    )
    if not ignore_rules_ok:
        errors.append(".gitignore is missing one or more required secret/runtime exclusions.")

    manifest_counts: dict[str, int] = {}
    for relative in MANIFEST_FILES:
        path = ROOT / relative
        try:
            payload = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(payload, dict):
                raise ValueError("top-level JSON value must be an object")
            if relative == "site-handler/manifest.json":
                if not isinstance(payload.get("files"), dict):
                    raise ValueError("site-handler manifest must contain a files object")
                manifest_counts[relative] = len(payload["files"])
            else:
                tasks = payload.get("tasks")
                if not isinstance(tasks, list) or not tasks:
                    raise ValueError("task manifest must contain a non-empty tasks array")
                manifest_counts[relative] = len(tasks)
            add_check(checks, f"json:{relative}", True, f"parsed successfully; entries={manifest_counts[relative]}")
        except Exception as exc:
            add_check(checks, f"json:{relative}", False, f"{type(exc).__name__}: {exc}")
            errors.append(f"Invalid manifest {relative}: {exc}")

    package_path = ROOT / "site-handler/manifest.json"
    package_ok = False
    package_detail = "Package manifest unavailable."
    if package_path.is_file():
        try:
            package = json.loads(package_path.read_text(encoding="utf-8-sig"))
            files = package.get("files", {})
            missing = sorted(REQUIRED_HANDLER_FILES - set(files))
            hash_errors: list[str] = []
            verified = 0
            for remote_name, descriptor in files.items():
                if not isinstance(descriptor, dict):
                    hash_errors.append(f"{remote_name}: descriptor is not an object")
                    continue
                try:
                    source = safe_package_path(str(descriptor["path"]))
                    expected = str(descriptor["sha256"]).lower()
                    if not re.fullmatch(r"[0-9a-f]{64}", expected):
                        raise ValueError("invalid SHA-256 field")
                    if not source.is_file():
                        raise FileNotFoundError(f"package file not found: {descriptor['path']}")
                    actual = hashlib.sha256(source.read_bytes()).hexdigest()
                    if actual != expected:
                        raise ValueError(f"SHA-256 mismatch (expected {expected}, got {actual})")
                    verified += 1
                except Exception as exc:
                    hash_errors.append(f"{remote_name}: {type(exc).__name__}: {exc}")
            package_ok = not missing and not hash_errors
            package_detail = (
                f"required_files_missing={missing}; verified={verified}/{len(files)}; "
                f"errors={hash_errors}; handler_version={package.get('handler_version')}; "
                f"updater_version={package.get('updater_version')}"
            )
        except Exception as exc:
            package_detail = f"{type(exc).__name__}: {exc}"
    add_check(checks, "site_handler_package_integrity", package_ok, package_detail)
    if not package_ok:
        errors.append("The PHP Site Handler package is incomplete or its SHA-256 manifest does not match.")

    dispatch_workflow = ROOT / ".github/workflows/cloud-sandbox-dispatch.yml"
    dispatch_text = dispatch_workflow.read_text(encoding="utf-8") if dispatch_workflow.is_file() else ""
    dispatch_ok = "inbox/**" in dispatch_text and "contents: write" in dispatch_text and "branches:" in dispatch_text
    add_check(
        checks,
        "inbox_dispatch_workflow",
        dispatch_ok,
        "Checks that inbox pushes trigger the dispatcher and that result publication has write permission.",
    )
    if not dispatch_ok:
        errors.append("The inbox dispatch workflow is missing its expected trigger or permissions.")

    unsafe_configs = []
    for path in ROOT.rglob("db.php"):
        if path.parent.name == "config":
            unsafe_configs.append(path.relative_to(ROOT).as_posix())
    for path in ROOT.rglob(".env*"):
        if path.is_file() and path.name != ".env.example":
            unsafe_configs.append(path.relative_to(ROOT).as_posix())
    unsafe_configs = sorted(set(unsafe_configs))
    add_check(
        checks,
        "no_local_site_credentials",
        not unsafe_configs,
        f"Repository scan for config/db.php and non-example .env files: {unsafe_configs}",
    )
    if unsafe_configs:
        errors.append("A local database configuration or environment file is present in the repository.")

    report = {
        "status": "success" if not errors else "failed",
        "repository": os.environ.get("GITHUB_REPOSITORY", "local"),
        "branch": os.environ.get("GITHUB_REF_NAME", "local"),
        "checks": checks,
        "manifest_entries": manifest_counts,
        "errors": errors,
        "real_site_contacted": False,
        "real_database_contacted": False,
        "credentials_read": False,
    }
    output_dir = Path(os.environ.get("CLOUD_TASK_ARTIFACTS", ROOT / "cloud-sandbox-output" / "setup-check"))
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "setup-preflight.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print(f"CLOUD_SANDBOX_SETUP_PREFLIGHT={report['status'].upper()}")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
