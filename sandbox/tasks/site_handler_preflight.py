from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, os.environ["CLOUD_SANDBOX_HELPERS"])

from site_handler import SiteFilesApiClient


def main() -> int:
    api = SiteFilesApiClient.from_environment()

    # Read-only checks only: no deployment, DDL, DML, backup, restore or file writes.
    handler = api.handler_capabilities()
    site_ping = api.ping()
    capabilities = api.capabilities(refresh=True)
    features = capabilities.get("features", {})
    if not isinstance(features, dict):
        features = {}

    database_result: dict[str, Any] = {
        "configured": features.get("database") is True,
        "checked": False,
        "connected": None,
        "driver": None,
    }
    if database_result["configured"]:
        database_ping = api.db_ping()
        database_result.update({
            "checked": True,
            "connected": database_ping.get("connected") is True,
            "driver": database_ping.get("driver"),
        })

    nested = handler.get("capabilities", {}) if isinstance(handler, dict) else {}
    handler_meta = nested.get("handler", {}) if isinstance(nested, dict) else {}
    result = {
        "status": "success",
        "handler_version": handler_meta.get("version") if isinstance(handler_meta, dict) else None,
        "site_files_api_reachable": isinstance(site_ping, dict),
        "database": database_result,
        "available_features": sorted(
            name for name, enabled in features.items() if enabled is True
        ),
        "credentials_emitted": False,
        "database_modified": False,
        "site_files_modified": False,
    }

    output_dir = Path(os.environ["CLOUD_TASK_ARTIFACTS"])
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "site-handler-preflight.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    print("SITE_HANDLER_PREFLIGHT=SUCCESS")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
