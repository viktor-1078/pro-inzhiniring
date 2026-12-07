from __future__ import annotations

import csv
import hashlib
import importlib.metadata
import json
import os
import platform
import random
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path


WORKSPACE = Path(os.environ["CLOUD_TASK_WORKSPACE"])
ARTIFACTS = Path(os.environ["CLOUD_TASK_ARTIFACTS"])
TASK_ID = os.environ.get("CLOUD_TASK_ID", "unknown")
WORKSPACE.mkdir(parents=True, exist_ok=True)
ARTIFACTS.mkdir(parents=True, exist_ok=True)


def save_json(name: str, payload: object) -> Path:
    path = ARTIFACTS / name
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def fetch_example(timeout: int = 25) -> dict:
    request = urllib.request.Request(
        "https://example.com/",
        headers={"User-Agent": "CloudSandboxFunctionalWorker/0.1"},
    )
    started = time.perf_counter()
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read()
        result = {
            "status": response.status,
            "bytes": len(body),
            "url": response.geturl(),
            "elapsed_seconds": round(time.perf_counter() - started, 3),
            "contains_example_domain": b"Example Domain" in body,
        }
    if result["status"] != 200 or not result["contains_example_domain"]:
        raise RuntimeError(f"Unexpected HTTP response: {result}")
    return result


def runtime_info() -> None:
    disk = shutil.disk_usage(WORKSPACE)
    result = {
        "task_id": TASK_ID,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "python": sys.version,
        "python_executable": sys.executable,
        "platform": platform.platform(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "working_directory": str(WORKSPACE),
        "free_disk_bytes": disk.free,
        "runner_os": os.environ.get("RUNNER_OS"),
        "runner_arch": os.environ.get("RUNNER_ARCH"),
    }
    save_json("runtime-info.json", result)
    print(json.dumps(result, ensure_ascii=False, indent=2))


def filesystem_io() -> None:
    size = 24 * 1024 * 1024
    payload = hashlib.shake_256(b"cloud-sandbox-file-io-test").digest(size)
    source = WORKSPACE / "large-payload.bin"
    copied = ARTIFACTS / "large-payload.bin"
    source.write_bytes(payload)
    shutil.copy2(source, copied)
    source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
    copied_hash = hashlib.sha256(copied.read_bytes()).hexdigest()
    if source_hash != copied_hash or len(payload) != size:
        raise RuntimeError("Large-file write/read/copy verification failed.")
    result = {
        "bytes_written": size,
        "sha256": source_hash,
        "copy_verified": True,
        "artifact": str(copied.name),
    }
    save_json("filesystem-result.json", result)
    print(json.dumps(result, indent=2))


def data_pipeline() -> None:
    source = WORKSPACE / "source.csv"
    output = ARTIFACTS / "category-summary.csv"
    json_output = ARTIFACTS / "category-summary.json"
    categories = ("catalog", "service", "delivery", "support")
    randomizer = random.Random(20261201)
    with source.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=("record_id", "category", "amount"))
        writer.writeheader()
        for index in range(12000):
            writer.writerow({
                "record_id": index + 1,
                "category": categories[index % len(categories)],
                "amount": randomizer.randint(100, 250000) / 100,
            })

    totals: dict[str, dict[str, float | int]] = {}
    with source.open("r", newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            item = totals.setdefault(row["category"], {"count": 0, "total": 0.0})
            item["count"] += 1
            item["total"] += float(row["amount"])

    summary = [
        {"category": key, "count": value["count"], "total": round(value["total"], 2)}
        for key, value in sorted(totals.items())
    ]
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=("category", "count", "total"))
        writer.writeheader()
        writer.writerows(summary)
    json_output.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    if sum(item["count"] for item in summary) != 12000:
        raise RuntimeError("Data pipeline record count does not match.")
    print(f"Processed 12000 CSV records into {len(summary)} groups.")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


def cpu_benchmark() -> None:
    started = time.perf_counter()
    digest = b"cloud-sandbox"
    for index in range(650000):
        digest = hashlib.sha256(digest + index.to_bytes(4, "little")).digest()
    elapsed = time.perf_counter() - started
    result = {
        "iterations": 650000,
        "elapsed_seconds": round(elapsed, 3),
        "result_sha256": digest.hex(),
    }
    save_json("cpu-benchmark.json", result)
    print(json.dumps(result, indent=2))


def process_spawn() -> None:
    child_code = (
        "import json, os, sys; "
        "print(json.dumps({'pid': os.getpid(), 'python': sys.version.split()[0], "
        "'message': 'child process completed'}))"
    )
    outputs = []
    for _ in range(4):
        completed = subprocess.run(
            [sys.executable, "-c", child_code],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
            check=True,
        )
        outputs.append(json.loads(completed.stdout.strip()))
    save_json("child-processes.json", outputs)
    print(json.dumps(outputs, indent=2))


def http_get() -> None:
    result = fetch_example()
    save_json("http-get.json", result)
    print(json.dumps(result, indent=2))


def http_parallel() -> None:
    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(lambda _: fetch_example(), range(4)))
    result = {
        "requests": len(results),
        "all_http_200": all(item["status"] == 200 for item in results),
        "total_elapsed_seconds": round(time.perf_counter() - started, 3),
        "responses": results,
    }
    if not result["all_http_200"]:
        raise RuntimeError("One or more parallel HTTP requests failed.")
    save_json("http-parallel.json", result)
    print(json.dumps(result, indent=2))


def browser_single() -> None:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            response = page.goto("https://example.com/", wait_until="domcontentloaded", timeout=45000)
            title = page.title()
            body = page.locator("body").inner_text(timeout=15000)
            if response is None or response.status != 200 or title != "Example Domain":
                raise RuntimeError(f"Chrome navigation check failed: status={getattr(response, 'status', None)}, title={title!r}")
            screenshot = ARTIFACTS / "chrome-example.png"
            page.screenshot(path=str(screenshot), full_page=True)
            result = {
                "browser": "Chrome",
                "version": browser.version,
                "http_status": response.status,
                "title": title,
                "body_length": len(body),
                "screenshot": screenshot.name,
            }
            save_json("chrome-single.json", result)
            print(json.dumps(result, indent=2))
        finally:
            browser.close()


def browser_multi_tab() -> None:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        try:
            context = browser.new_context()
            pages = [context.new_page() for _ in range(5)]
            results = []
            for index, page in enumerate(pages, start=1):
                response = page.goto("https://example.com/", wait_until="domcontentloaded", timeout=45000)
                title = page.title()
                if response is None or response.status != 200 or title != "Example Domain":
                    raise RuntimeError(f"Tab {index} did not load correctly: {title!r}")
                if index == 1:
                    page.screenshot(path=str(ARTIFACTS / "chrome-multi-tab.png"), full_page=True)
                results.append({"tab": index, "status": response.status, "title": title})
            if len(context.pages) != 5:
                raise RuntimeError(f"Expected 5 open tabs, found {len(context.pages)}")
            save_json("chrome-tabs.json", {"browser_version": browser.version, "tabs": results})
            print(json.dumps({"browser_version": browser.version, "tabs": results}, indent=2))
            context.close()
        finally:
            browser.close()


def json_transform() -> None:
    records = [
        {"id": index, "active": index % 3 != 0, "value": index * 1.75, "group": index % 10}
        for index in range(20000)
    ]
    active = [item for item in records if item["active"] and item["value"] >= 10000]
    grouped: dict[int, float] = {}
    for item in active:
        grouped[item["group"]] = grouped.get(item["group"], 0.0) + item["value"]
    result = {
        "input_records": len(records),
        "selected_records": len(active),
        "group_totals": {str(key): round(value, 2) for key, value in sorted(grouped.items())},
    }
    save_json("json-transform.json", result)
    print(json.dumps(result, indent=2))


def package_check() -> None:
    packages = {}
    for package in ("playwright", "pip", "setuptools"):
        try:
            packages[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            packages[package] = None
    if not packages["playwright"]:
        raise RuntimeError("The Playwright package is not installed.")
    save_json("package-versions.json", packages)
    print(json.dumps(packages, indent=2))


def overlap_probe() -> None:
    started = datetime.now(timezone.utc).isoformat()
    print(f"Task started at {started}; sleeping for 3 seconds to measure worker overlap.", flush=True)
    time.sleep(3)
    finished = datetime.now(timezone.utc).isoformat()
    result = {"started_utc": started, "finished_utc": finished, "sleep_seconds": 3}
    save_json("overlap-probe.json", result)
    print(json.dumps(result, indent=2))


TASKS = {
    "runtime-info": runtime_info,
    "filesystem-io": filesystem_io,
    "data-pipeline": data_pipeline,
    "cpu-benchmark": cpu_benchmark,
    "process-spawn": process_spawn,
    "http-get": http_get,
    "http-parallel": http_parallel,
    "chrome-single": browser_single,
    "chrome-multi-tab": browser_multi_tab,
    "json-transform": json_transform,
    "package-check": package_check,
    "overlap-probe": overlap_probe,
}


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in TASKS:
        raise SystemExit(f"Usage: {Path(sys.argv[0]).name} <task-kind>; choices: {', '.join(TASKS)}")
    kind = sys.argv[1]
    gate_value = os.environ.get("CLOUD_TASK_START_GATE_EPOCH")
    if gate_value:
        gate_epoch = float(gate_value)
        wait_seconds = gate_epoch - time.time()
        if wait_seconds > 0:
            print(f"Task process created; waiting {wait_seconds:.2f}s for coordinated start.", flush=True)
            time.sleep(wait_seconds)
        print("TASK_START_GATE_RELEASED", flush=True)
    print(f"FUNCTIONAL_TASK_START id={TASK_ID} kind={kind}", flush=True)
    started = time.perf_counter()
    TASKS[kind]()
    print(f"FUNCTIONAL_TASK_DONE id={TASK_ID} kind={kind} elapsed={time.perf_counter() - started:.3f}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
