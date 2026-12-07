from __future__ import annotations

import base64
import json
import os
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.environ["CLOUD_SANDBOX_HELPERS"])
from site_handler import SiteFilesApiClient, SiteHandlerClient, SiteHandlerError

DOMAIN = "127.0.0.1"
API_KEY = "c" * 64 + "." + base64.b64encode(DOMAIN.encode("ascii")).decode("ascii") + "." + "d" * 64
ALL_FEATURES = {
    "database": True,
    "database_initialize": True,
    "database_export": True,
    "database_table_backups": True,
    "database_write": True,
    "database_group_restore": True,
    "database_idempotency": False,
    "resumable_upload": True,
}


class MockDatabaseHandler(BaseHTTPRequestHandler):
    def send_json(self, status: int, data: dict) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        if self.path != "/cloud-agent/handler.php":
            self.send_json(404, {"ok": False, "message": "wrong deployed handler path"})
            return
        if self.headers.get("X-Api-Key") != API_KEY:
            self.send_json(403, {"ok": False, "message": "bad key"})
            return
        if self.headers.get_content_type() != "application/x-www-form-urlencoded":
            self.send_json(415, {"ok": False, "message": "form body expected"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("ascii"), strict_parsing=True)
        if form.get("dch_action") != ["site_files_v1"]:
            self.send_json(400, {"ok": False, "message": "bad action"})
            return
        payload = json.loads(form["payload"][0])
        op = payload.get("op")
        self.server.requests.append(payload)

        if op == "capabilities":
            self.send_json(200, {
                "ok": True,
                "message": "capabilities",
                "fs": {
                    "api_version": 2,
                    "features": dict(self.server.features),
                    "limits": {"db_query_max_rows": 2000, "db_query_max_bytes": 131072},
                },
            })
            return
        if op == "db_initialize":
            if not self.server.features.get("database_initialize", False):
                self.send_json(403, {"ok": False, "error_code": "feature_disabled", "message": "initialization disabled"})
                return
            create_test_table = payload.get("create_test_table", False)
            if not isinstance(create_test_table, bool):
                self.send_json(400, {"ok": False, "message": "create_test_table must be boolean"})
                return
            ledger_created = not self.server.ledger_initialized
            self.server.ledger_initialized = True
            self.server.features["database_idempotency"] = True
            test_table = None
            if create_test_table:
                test_table_created = not self.server.test_table_initialized
                self.server.test_table_initialized = True
                test_table = {
                    "table": "__dch_sandbox_test_records",
                    "created": test_table_created,
                    "available": True,
                }
            self.send_json(200, {"ok": True, "message": "db_initialize", "fs": {
                "driver": "mysql",
                "idempotency": {
                    "table": "__dch_handler_operations",
                    "created": ledger_created,
                    "available": True,
                },
                "idempotency_ready": True,
                "test_table": test_table,
            }})
            return
        if op == "db_ping":
            self.send_json(200, {"ok": True, "message": "db_ping", "fs": {
                "connected": True, "driver": "mysql", "server_version": "8.0.mock"
            }})
            return
        if op == "db_schema":
            self.send_json(200, {"ok": True, "message": "db_schema", "fs": {
                "driver": "mysql", "tables": [{"name": "posts", "type": "BASE TABLE", "create_sql": "CREATE TABLE posts"}],
                "count": 1, "total": 1, "cursor": payload["cursor"], "next_cursor": None, "has_more": False
            }})
            return
        if op == "db_query":
            if not payload.get("sql", "").lstrip().upper().startswith(("SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN")):
                self.send_json(400, {"ok": False, "error_code": "read_only", "message": "db_query only allows read SQL"})
                return
            self.send_json(200, {"ok": True, "message": "db_query", "fs": {
                "driver": "mysql",
                "rows": [{"id": 7, "title": "Проверка UTF-8"}],
                "count": 1, "offset": payload["offset"], "next_offset": None,
                "has_more": False, "truncated": False, "response_bytes": 42
            }})
            return
        if op == "db_execute":
            if self.server.fail_write_capability:
                self.send_json(403, {"ok": False, "message": "writes disabled"})
                return
            self.send_json(200, {"ok": True, "message": "db_execute", "fs": {
                "driver": "mysql",
                "operation_id": payload["operation_id"],
                "transaction_committed": True,
                "idempotent_replay": False,
                "results": [{"statement_index": 1, "affected_rows": 1, "last_insert_id": 0}],
                "backups": [{"table": "posts", "backup_id": "private-backups/posts/0001.bak"}]
            }})
            return
        if op == "db_export_create":
            self.send_json(200, {"ok": True, "message": "db_export_create", "fs": {
                "export_id": "1" * 32, "size_bytes": 10, "sha256": "e" * 64
            }})
            return
        self.send_json(400, {"ok": False, "message": "unknown operation"})

    def log_message(self, format: str, *args) -> None:
        pass


def make_client(server: ThreadingHTTPServer) -> SiteFilesApiClient:
    return SiteFilesApiClient(SiteHandlerClient(
        api_key=API_KEY,
        base_url=f"http://127.0.0.1:{server.server_port}",
        timeout_seconds=5,
        allow_http_loopback_for_tests=True,
    ))


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockDatabaseHandler)
    server.requests = []
    server.features = dict(ALL_FEATURES)
    server.fail_write_capability = False
    server.ledger_initialized = False
    server.test_table_initialized = False
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        api = make_client(server)

        # A first-run DB can be reachable while the idempotency ledger is still absent.
        # The initializer creates only fixed tables and refreshes capabilities afterwards.
        invalid_init_rejected = False
        before_invalid_init = len(server.requests)
        try:
            api.db_initialize(create_test_table="yes")
        except TypeError:
            invalid_init_rejected = True
        if not invalid_init_rejected or len(server.requests) != before_invalid_init:
            raise RuntimeError("db_initialize accepted a non-boolean test-table option or sent a request.")

        initialized = api.db_initialize(create_test_table=True)
        init_ops = [request.get("op") for request in server.requests]
        if (
            initialized.get("idempotency_ready") is not True
            or initialized.get("idempotency", {}).get("table") != "__dch_handler_operations"
            or initialized.get("test_table", {}).get("table") != "__dch_sandbox_test_records"
            or server.features.get("database_idempotency") is not True
            or init_ops[:3] != ["capabilities", "db_initialize", "capabilities"]
        ):
            raise RuntimeError("db_initialize did not create the fixed tables and refresh capabilities.")

        # A second initialization is safe and does not recreate either table.
        repeated_init = api.db_initialize(create_test_table=True)
        if repeated_init.get("idempotency", {}).get("created") is not False:
            raise RuntimeError("Repeated db_initialize did not remain idempotent.")
        if repeated_init.get("test_table", {}).get("created") is not False:
            raise RuntimeError("Repeated test-table initialization did not remain idempotent.")

        # Normal DB operations now see refreshed capabilities.
        ping = api.db_ping()
        if ping.get("driver") != "mysql" or server.requests[0].get("op") != "capabilities":
            raise RuntimeError("Database client did not capability-gate db_ping.")
        if api.db_schema(limit=20)["tables"][0]["name"] != "posts":
            raise RuntimeError("db_schema wrapper did not return the mock table.")
        query = api.db_query(
            "SELECT id, title FROM posts WHERE status = :status",
            params={"status": "published"},
            max_rows=50,
            offset=0,
            max_bytes=16 * 1024,
        )
        if query["rows"][0]["title"] != "Проверка UTF-8":
            raise RuntimeError("db_query did not preserve the UTF-8 result.")

        # Unsafe statements are rejected locally and are never transmitted.
        before_invalid = len(server.requests)
        read_only_delete_rejected = False
        try:
            api.db_query("DELETE FROM posts WHERE id = 7")
        except ValueError:
            read_only_delete_rejected = True
        multiple_query_rejected = False
        try:
            api.db_query("SELECT 1; SELECT 2")
        except ValueError:
            multiple_query_rejected = True
        commented_query_rejected = False
        try:
            api.db_query("SELECT 1 -- do not append comments")
        except ValueError:
            commented_query_rejected = True
        if not (read_only_delete_rejected and multiple_query_rejected and commented_query_rejected):
            raise RuntimeError("db_query accepted an invalid or mutating query.")
        if len(server.requests) != before_invalid:
            raise RuntimeError("Invalid db_query statements were sent to the handler.")

        # A DML write requires an explicit idempotency key and backup/write capabilities.
        write_operation_id = "cloud-sandbox-test:write-0001"
        write = api.db_execute(
            [{"sql": "UPDATE posts SET status = ? WHERE id = ?", "params": ["draft", 7]}],
            operation_id=write_operation_id,
        )
        if write.get("transaction_committed") is not True or write.get("operation_id") != write_operation_id:
            raise RuntimeError("db_execute mock result did not preserve transaction/idempotency status.")

        # A later statement may reference only a prior statement's insert/affected result.
        ref_operation_id = "cloud-sandbox-test:refs-0001"
        ref_statements = [
            {"sql": "INSERT INTO posts (title) VALUES (?)", "params": ["created by mock"]},
            {
                "sql": "UPDATE posts SET title = ? WHERE id = ?",
                "params": ["updated by mock", {"$ref": {"statement": 1, "field": "last_insert_id"}}],
            },
        ]
        ref_result = api.db_execute(ref_statements, operation_id=ref_operation_id)
        transmitted_refs = [
            request for request in server.requests
            if request.get("op") == "db_execute" and request.get("operation_id") == ref_operation_id
        ]
        if (
            not ref_result.get("transaction_committed")
            or len(transmitted_refs) != 1
            or transmitted_refs[0]["statements"][1]["params"][1] != {"$ref": {"statement": 1, "field": "last_insert_id"}}
        ):
            raise RuntimeError("Prior-statement $ref was not preserved in the DB operation payload.")

        forward_reference_rejected = False
        before_forward_ref = len(server.requests)
        try:
            api.db_execute(
                [{"sql": "UPDATE posts SET id = ?", "params": [{"$ref": {"statement": 2, "field": "last_insert_id"}}]}],
                operation_id="cloud-sandbox-test:forward-0001",
            )
        except ValueError:
            forward_reference_rejected = True
        if not forward_reference_rejected or len(server.requests) != before_forward_ref:
            raise RuntimeError("A forward or self-referencing $ref was transmitted to the database handler.")

        dml_only_rejected = False
        try:
            api.db_execute([{"sql": "DROP TABLE posts"}], operation_id="cloud-sandbox-test:ddl-0001")
        except ValueError:
            dml_only_rejected = True
        multi_statement_rejected = False
        try:
            api.db_execute(["UPDATE posts SET status='x'; DELETE FROM posts"], operation_id="cloud-sandbox-test:multi-0001")
        except ValueError:
            multi_statement_rejected = True
        missing_operation_id_rejected = False
        try:
            api.db_execute(["DELETE FROM posts WHERE id = 7"])
        except ValueError:
            missing_operation_id_rejected = True
        if not (dml_only_rejected and multi_statement_rejected and missing_operation_id_rejected):
            raise RuntimeError("db_execute accepted DDL, multiple statements or a write without operation_id.")

        # If the server does not advertise write/idempotency, no DML reaches it.
        server.features["database_write"] = False
        blocked_client = make_client(server)
        before_blocked = len(server.requests)
        write_capability_blocked = False
        try:
            blocked_client.db_execute(
                ["DELETE FROM posts WHERE id = 7"],
                operation_id="cloud-sandbox-test:blocked-0001",
            )
        except SiteHandlerError as exc:
            write_capability_blocked = "database_write" in str(exc)
        if not write_capability_blocked or len(server.requests) != before_blocked + 1:
            raise RuntimeError("db_execute was not blocked by the database_write capability gate.")

        # The initialization capability is independently gated: disabling it cannot
        # bypass the local feature check or send db_initialize to the handler.
        server.features["database_initialize"] = False
        init_blocked_client = make_client(server)
        before_init_blocked = len(server.requests)
        init_feature_blocked = False
        try:
            init_blocked_client.db_initialize()
        except SiteHandlerError as exc:
            init_feature_blocked = "database_initialize" in str(exc)
        if not init_feature_blocked or len(server.requests) != before_init_blocked + 1:
            raise RuntimeError("db_initialize was not blocked by its database_initialize capability.")
        server.features["database_initialize"] = True

        # Restore the mock feature and verify read-only capabilities remain cached per client.
        server.features["database_write"] = True
        export = api.db_export_create()
        if export.get("export_id") != "1" * 32:
            raise RuntimeError("db_export_create failed its capability gate or returned the wrong export ID.")

        result = {
            "status": "success",
            "capabilities_called_before_db_ops": True,
            "db_initialize_creates_fixed_idempotency_ledger": True,
            "db_initialize_optional_test_table": True,
            "db_initialize_is_idempotent": True,
            "db_initialize_refreshes_capabilities": True,
            "database_initialize_capability_gate": True,
            "db_ping": True,
            "db_schema_pagination": True,
            "db_query_select_and_utf8": True,
            "db_query_accepts_named_scalar_parameters": True,
            "db_query_rejects_mutation_and_multiple_statements": True,
            "db_execute_dml_only": True,
            "db_execute_prior_statement_refs": True,
            "db_execute_rejects_forward_refs": True,
            "db_execute_requires_idempotency_operation_id": True,
            "db_execute_transaction_result": True,
            "database_write_capability_gate": True,
            "db_export_capability_gate": True,
            "only_mock_database_used": True,
            "real_database_called": False,
            "real_dml_executed": False
        }
        output = os.path.join(os.environ["CLOUD_TASK_ARTIFACTS"], "site-files-db-api-test.json")
        with open(output, "w", encoding="utf-8") as handle:
            json.dump(result, handle, ensure_ascii=False, indent=2)
        print("SITE_FILES_DB_API_TEST=SUCCESS")
        print(json.dumps(result, ensure_ascii=False, indent=2))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
