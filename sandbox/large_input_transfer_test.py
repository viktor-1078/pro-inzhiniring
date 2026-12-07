from __future__ import annotations

import hashlib
import json
import os
import sys
import uuid
from pathlib import Path
from tempfile import TemporaryDirectory

helpers = os.environ.get("CLOUD_SANDBOX_HELPERS")
if not helpers:
    raise RuntimeError("CLOUD_SANDBOX_HELPERS is not set.")
sys.path.insert(0, helpers)

import dispatch_worker
import worker


def digest_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def main() -> int:
    uploads_root = dispatch_worker.UPLOADS_ROOT
    inbox_root = dispatch_worker.INBOX_ROOT
    uploads_root.mkdir(parents=True, exist_ok=True)
    inbox_root.mkdir(parents=True, exist_ok=True)

    file_name = f"large-input-fixture-{uuid.uuid4().hex}.bin"
    source = uploads_root / file_name
    manifest_path = inbox_root / f"large-input-fixture-{uuid.uuid4().hex}.json"
    workspace_root = Path(os.environ["CLOUD_TASK_ARTIFACTS"]) / "workspace-check"
    input_size = 32 * 1024 * 1024 + 137
    chunk = bytes(range(256)) * 4096  # exactly 1 MiB

    source_hash = hashlib.sha256()
    try:
        remaining = input_size
        with source.open("wb") as handle:
            counter = 0
            while remaining:
                block = chunk[:min(len(chunk), remaining)]
                # Change each block slightly so the test is not only a repeated constant.
                if counter:
                    block = bytes((value + counter) & 0xFF for value in block)
                handle.write(block)
                source_hash.update(block)
                remaining -= len(block)
                counter += 1

        manifest = {
            "version": 1,
            "name": "Large streaming input fixture",
            "workers": 1,
            "timeout_seconds": 60,
            "tasks": [{
                "id": "large-input-fixture",
                "name": "Copy a large upload through the inbox normalizer",
                "script": "sandbox/large_input_transfer_test.py",
                "files": {
                    "input/large.bin": {
                        "repository_path": f"uploads/{file_name}"
                    }
                },
            }],
        }
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")

        uploaded_total = [0]
        tasks, workers, timeout, name, profiles = dispatch_worker.load_manifest(manifest_path, uploaded_total)
        normalized = tasks[0]["files"]["input/large.bin"]
        if "runner_path" not in normalized or "base64" in normalized:
            raise RuntimeError("Dispatcher did not normalize repository_path to a runner_path descriptor.")
        if normalized["runner_path"] != f"uploads/{file_name}":
            raise RuntimeError("Dispatcher produced an unexpected runner_path.")
        if uploaded_total[0] != input_size:
            raise RuntimeError(f"Dispatcher byte accounting mismatch: {uploaded_total[0]} != {input_size}")

        # Validate and materialize the normalized task using the real worker input routine.
        worker.validate_manifest({"tasks": tasks})
        workspace_root.mkdir(parents=True, exist_ok=True)
        worker.prepare_task_inputs(tasks[0], workspace_root)
        copied = workspace_root / "input" / "large.bin"
        copied_size = copied.stat().st_size
        copied_sha256 = digest_file(copied)
        expected_sha256 = source_hash.hexdigest()

        if copied_size != input_size or copied_sha256 != expected_sha256:
            raise RuntimeError(
                f"Large input copy mismatch: size={copied_size}/{input_size}; "
                f"sha256={copied_sha256}/{expected_sha256}"
            )

        # Verify the explicit per-file and per-run limits without
        # materializing multiple large payloads in memory.
        limit_fixture = uploads_root / f"large-input-limit-{uuid.uuid4().hex}.bin"
        try:
            with limit_fixture.open("wb") as handle:
                handle.truncate(dispatch_worker.MAX_FILE_BYTES + 1)

            oversized_manifest = {
                "version": 1,
                "name": "Oversized input must be rejected",
                "tasks": [{
                    "id": "oversized-input",
                    "script": "sandbox/large_input_transfer_test.py",
                    "files": {"input/oversized.bin": {
                        "repository_path": f"uploads/{limit_fixture.name}"
                    }},
                }],
            }
            manifest_path.write_text(json.dumps(oversized_manifest), encoding="utf-8")
            oversized_rejected = False
            try:
                dispatch_worker.load_manifest(manifest_path, [0])
            except ValueError as exc:
                oversized_rejected = "exceeds" in str(exc)
            if not oversized_rejected:
                raise RuntimeError("Dispatcher accepted a repository input larger than the per-file limit.")

            with limit_fixture.open("wb") as handle:
                handle.truncate(dispatch_worker.MAX_FILE_BYTES)

            total_manifest = {
                "version": 1,
                "name": "Aggregate input limit fixture",
                "tasks": [
                    {
                        "id": f"aggregate-{index}",
                        "script": "sandbox/large_input_transfer_test.py",
                        "files": {f"input/file-{index}.bin": {
                            "repository_path": f"uploads/{limit_fixture.name}"
                        }},
                    }
                    for index in range(5)
                ],
            }
            manifest_path.write_text(json.dumps(total_manifest), encoding="utf-8")
            aggregate_rejected = False
            try:
                dispatch_worker.load_manifest(manifest_path, [0])
            except ValueError as exc:
                aggregate_rejected = "Total repository input files exceed" in str(exc)
            if not aggregate_rejected:
                raise RuntimeError("Dispatcher accepted repository input files beyond the aggregate run limit.")
        finally:
            limit_fixture.unlink(missing_ok=True)

        result = {
            "status": "success",
            "source_bytes": input_size,
            "copied_bytes": copied_size,
            "sha256": copied_sha256,
            "streaming_copy_chunk_bytes": 1024 * 1024,
            "dispatcher_used_base64": False,
            "dispatcher_byte_accounting": uploaded_total[0],
            "per_file_limit_bytes": dispatch_worker.MAX_FILE_BYTES,
            "per_run_limit_bytes": dispatch_worker.MAX_TOTAL_UPLOAD_BYTES,
            "real_dispatch_normalizer_used": True,
            "real_worker_input_copy_used": True,
            "oversized_single_file_rejected": oversized_rejected,
            "aggregate_run_limit_rejected": aggregate_rejected,
        }
        out = Path(os.environ["CLOUD_TASK_ARTIFACTS"]) / "large-input-transfer-test.json"
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print("LARGE_INPUT_STREAMING_TEST=SUCCESS")
        print(json.dumps(result, ensure_ascii=False, indent=2))
    finally:
        source.unlink(missing_ok=True)
        manifest_path.unlink(missing_ok=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
