from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

MANIFEST_NAME = "DISTRIBUTION_MANIFEST.json"
VERSION_NAME = "VERSION.json"
MANIFEST_SCHEMA = "cloud-agent-cloud-sandbox.distribution-manifest"
VERSION_SCHEMA = "cloud-agent-cloud-sandbox.version"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class DistributionValidationError(Exception):
    """Raised when the distribution metadata is malformed."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DistributionValidationError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _load_json(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise DistributionValidationError(f"cannot read {path.name}: {exc}") from exc
    try:
        value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError, DistributionValidationError) as exc:
        raise DistributionValidationError(f"invalid {path.name}: {exc}") from exc
    if not isinstance(value, dict):
        raise DistributionValidationError(f"{path.name} must contain a JSON object")
    return value


def _tracked_files(root: Path) -> list[str]:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", b"")
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", errors="replace")
        raise DistributionValidationError(f"could not enumerate Git-tracked files: {detail or exc}") from exc
    return [item.decode("utf-8") for item in completed.stdout.split(b"\0") if item]


def _safe_file(root: Path, relative: str) -> Path:
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise DistributionValidationError(f"invalid package path: {relative!r}")
    pure = PurePosixPath(relative)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
        raise DistributionValidationError(f"unsafe package path: {relative!r}")
    if pure.as_posix() != relative:
        raise DistributionValidationError(f"non-canonical package path: {relative!r}")
    candidate = root.joinpath(*pure.parts)
    try:
        if candidate.is_symlink():
            raise DistributionValidationError(f"symbolic links are not allowed in the package: {relative}")
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise DistributionValidationError(f"package file is missing: {relative}") from exc
    if not resolved.is_relative_to(root.resolve()):
        raise DistributionValidationError(f"package path escapes repository root: {relative!r}")
    if not resolved.is_file():
        raise DistributionValidationError(f"package path is not a regular file: {relative}")
    return resolved


def _timestamp_is_aware(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.utcoffset() is not None


def validate_distribution(
    repo_root: Path,
    tracked_paths: Iterable[str] | None = None,
    expected_repository: str | None = None,
    expected_branch: str = "main",
) -> dict[str, Any]:
    """Validate metadata, exact package membership, and SHA-256 of every package file."""
    root = repo_root.resolve()
    errors: list[str] = []
    checked = 0

    try:
        manifest = _load_json(root / MANIFEST_NAME)
        version = _load_json(root / VERSION_NAME)
    except DistributionValidationError as exc:
        return {"status": "failed", "checked_files": 0, "manifest_files": 0, "errors": [str(exc)]}

    if manifest.get("schema") != MANIFEST_SCHEMA:
        errors.append(f"{MANIFEST_NAME}: schema must be {MANIFEST_SCHEMA!r}")
    if type(manifest.get("manifest_version")) is not int or manifest.get("manifest_version") != 1:
        errors.append(f"{MANIFEST_NAME}: manifest_version must be integer 1")
    if version.get("schema") != VERSION_SCHEMA:
        errors.append(f"{VERSION_NAME}: schema must be {VERSION_SCHEMA!r}")

    manifest_version = manifest.get("version")
    package_version = version.get("version")
    if not isinstance(manifest_version, str) or not manifest_version.strip():
        errors.append(f"{MANIFEST_NAME}: version must be a non-empty string")
    if not isinstance(package_version, str) or not package_version.strip():
        errors.append(f"{VERSION_NAME}: version must be a non-empty string")
    if manifest_version != package_version:
        errors.append(
            f"version mismatch: {VERSION_NAME}={package_version!r}, "
            f"{MANIFEST_NAME}={manifest_version!r}"
        )

    manifest_channel = manifest.get("channel")
    package_channel = version.get("channel")
    if not isinstance(manifest_channel, str) or not manifest_channel.strip():
        errors.append(f"{MANIFEST_NAME}: channel must be a non-empty string")
    if not isinstance(package_channel, str) or not package_channel.strip():
        errors.append(f"{VERSION_NAME}: channel must be a non-empty string")
    if manifest_channel != package_channel:
        errors.append(
            f"channel mismatch: {VERSION_NAME}={package_channel!r}, "
            f"{MANIFEST_NAME}={manifest_channel!r}"
        )

    repository = manifest.get("distribution_repository")
    branch = manifest.get("distribution_branch")
    if not isinstance(repository, str) or not REPOSITORY_RE.fullmatch(repository):
        errors.append(f"{MANIFEST_NAME}: invalid distribution_repository")
    if not isinstance(branch, str) or not branch:
        errors.append(f"{MANIFEST_NAME}: distribution_branch must be a non-empty string")
    if expected_repository and repository != expected_repository:
        errors.append(
            f"repository mismatch: manifest={repository!r}, expected={expected_repository!r}"
        )
    if expected_branch and branch != expected_branch:
        errors.append(f"branch mismatch: manifest={branch!r}, expected={expected_branch!r}")
    if version.get("source_repository") != repository:
        errors.append(
            f"source_repository mismatch: VERSION.json={version.get('source_repository')!r}, "
            f"manifest={repository!r}"
        )
    if version.get("source_branch") != branch:
        errors.append(
            f"source_branch mismatch: VERSION.json={version.get('source_branch')!r}, "
            f"manifest={branch!r}"
        )

    source_commit = manifest.get("source_commit")
    if not isinstance(source_commit, str) or not COMMIT_RE.fullmatch(source_commit):
        errors.append(f"{MANIFEST_NAME}: source_commit must be a 40-character lowercase Git SHA")
    if not _timestamp_is_aware(manifest.get("published_at_utc")):
        errors.append(f"{MANIFEST_NAME}: published_at_utc must be an ISO-8601 timestamp with timezone")

    files = manifest.get("files")
    if not isinstance(files, dict):
        errors.append(f"{MANIFEST_NAME}: files must be a JSON object")
        files = {}

    if MANIFEST_NAME in files:
        errors.append(f"{MANIFEST_NAME} must not include its own SHA-256 in files")
    if VERSION_NAME not in files:
        errors.append(f"{VERSION_NAME} is missing from {MANIFEST_NAME} -> files")

    # Compare the manifest against the Git tree, not against a hand-maintained allowlist.
    try:
        tracked = set(tracked_paths if tracked_paths is not None else _tracked_files(root))
        expected_package_files = tracked - {MANIFEST_NAME}
        listed_package_files = set(files)
        missing = sorted(expected_package_files - listed_package_files)
        unexpected = sorted(listed_package_files - expected_package_files)
        if missing:
            errors.append("files missing from distribution manifest: " + ", ".join(missing))
        if unexpected:
            errors.append("manifest lists files not tracked by Git: " + ", ".join(unexpected))
        if MANIFEST_NAME not in tracked:
            errors.append(f"{MANIFEST_NAME} is not tracked by Git")
    except DistributionValidationError as exc:
        errors.append(str(exc))
        tracked = set()

    for relative, expected_hash in sorted(files.items()):
        if not isinstance(expected_hash, str) or not SHA256_RE.fullmatch(expected_hash):
            errors.append(f"{relative}: SHA-256 must be 64 lowercase hexadecimal characters")
            continue
        try:
            path = _safe_file(root, relative)
            actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            checked += 1
            if actual_hash != expected_hash:
                errors.append(
                    f"{relative}: SHA-256 mismatch; manifest={expected_hash}, actual={actual_hash}"
                )
        except (OSError, DistributionValidationError) as exc:
            errors.append(f"{relative}: {exc}")

    return {
        "status": "success" if not errors else "failed",
        "repository": repository if isinstance(repository, str) else None,
        "branch": branch if isinstance(branch, str) else None,
        "version": package_version if isinstance(package_version, str) else None,
        "channel": package_channel if isinstance(package_channel, str) else None,
        "checked_files": checked,
        "manifest_files": len(files),
        "tracked_files": len(tracked),
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify Cloud Sandbox distribution metadata and SHA-256 checksums."
    )
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--expected-repository", default=os.environ.get("GITHUB_REPOSITORY"))
    parser.add_argument("--expected-branch", default="main")
    args = parser.parse_args()

    try:
        report = validate_distribution(
            args.repo_root,
            expected_repository=args.expected_repository,
            expected_branch=args.expected_branch,
        )
    except Exception as exc:  # Keep CI failure actionable even for unexpected filesystem errors.
        report = {
            "status": "failed",
            "checked_files": 0,
            "manifest_files": 0,
            "errors": [f"{type(exc).__name__}: {exc}"],
        }

    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    print(rendered)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as summary:
            summary.write("# Cloud Sandbox distribution integrity\n\n")
            summary.write(f"- Status: **{report['status'].upper()}**\n")
            summary.write(f"- Version: **{report.get('version', 'unknown')}**\n")
            summary.write(f"- SHA-256 checked: **{report.get('checked_files', 0)}**\n")
            summary.write(f"- Manifest entries: **{report.get('manifest_files', 0)}**\n")
            if report["errors"]:
                summary.write("\n## Errors\n")
                for error in report["errors"]:
                    summary.write(f"- {error}\n")

    return 0 if report["status"] == "success" else 1


if __name__ == "__main__":
    sys.exit(main())
