# Changelog

## 2.2.0 — 2026-11-22

- Added parameter references between DML statements in one transaction so generated IDs and affected-row counts can be reused by later statements.
- Added transaction IDs to all table backups created by one db_execute package.
- Added FK-aware grouped table restore with completeness and cycle checks, undo snapshots and explicit restore ordering.
- Added optional atomic idempotency for db_execute through the preinstalled __dch_handler_operations InnoDB ledger.
- Hardened read-only db_query against comments, INTO, row-locking clauses and known side-effect functions.
- Added mandatory AI database-operation guidance and an optional idempotency-table installation script.
- Expanded MySQL 8.4 integration tests for references, idempotent retry, conflicting operation IDs, grouped restore and read-query restrictions.

## 2.1.3 — 2026-11-21

- Made Site Files API v2 capabilities use the single runtime DCH_HANDLER_VERSION constant rather than a stale hard-coded version.
- Added a typed file_not_found error with HTTP 404 for missing paths in read, delete, copy/move source, stat and hash operations; unsupported file types and permission failures remain distinct.
- Added post-delete regression checks proving that a successful delete is followed by deliberate file_not_found results from hash/stat and an empty parent-directory listing.
- Added regression coverage for handler-version parity and for distinguishing a missing file from a directory passed to hash.

## 2.1.2 — 2026-11-21

- Replaced the blanket rejection of inbound FK cascades with a bounded dependency-graph walk based on the actual DML action.
- Back up the target table and every transitive child table that can be changed by ON DELETE/ON UPDATE CASCADE, SET NULL or SET DEFAULT before the first DML statement.
- Keep RESTRICT/NO ACTION behavior enforced by MySQL; any SQL failure rolls back the complete batch and removes temporary backups only after a confirmed rollback.
- Fail closed on unreadable FK metadata, oversized dependency graphs, non-transactional dependent tables, trigger-bearing tables or any dependent-table backup failure.
- Added MySQL 8.4 regression coverage for four-child DELETE, REPLACE, ON UPDATE CASCADE, ON DUPLICATE KEY UPDATE, transitive DELETE/UPDATE actions, SET NULL, empty and composite dependencies, self-references, RESTRICT/NO ACTION, backup failure and rollback after cascade.
- Rejects DML comments that could hide an upsert action, preserves numeric-only table names, and fails closed on cross-schema inbound foreign keys that cannot be backed up by the current-schema store.

## 2.1.1 — 2026-11-21

## 2.1.1 — 2026-11-21

- Fixed parent-table INSERT rejection when child tables use incoming ON DELETE CASCADE foreign keys; cascade checks now depend on the actual DML action.
- Kept protection for DELETE/REPLACE and UPDATE/upsert operations that can cascade into dependent tables.
- Added structured safe DB diagnostics with operation stage, table, statement index, SQLSTATE and MySQL driver code.
- Removed backup files from transactions confirmed rolled back; retained backups if rollback itself fails.
- Added MySQL regression tests for a five-table parent/child insert package, inline and parameterized INSERT, FK failure rollback and backup failure diagnostics.
- Validated under PHP 8.5 and MySQL 8.4.

## 2.1.0 — 2026-11-21

- Replaced the optional private database adapter with native PDO connection through the existing protected site config/db.php.
- Added automatic full-table snapshots before INSERT/REPLACE/UPDATE/DELETE; if backup creation fails, the write is rejected.
- Restricted db_execute to single-table DML and transaction-capable MySQL tables.
- Added db_backup_list, db_backup_restore and db_backup_delete; restore preserves the current table as an undo backup.
- Added MySQL integration tests for CRUD, binary fields, backup/restore, forbidden DDL and fail-closed backup handling.
- Kept config/db.php fully protected from the Site Files API.

# Changelog

All notable changes to DCH Site Handler are documented here.

## 2.0.0 — source import and repository organization (2026-11-20)

- Added the PHP handler and security implementation under `src/`.
- Added the database adapter example and API v2 documentation.
- Added the isolated test harness under `tests/`.
- Added release metadata, test results and an updated SHA-256 manifest under `releases/2.0.0/`.
- Replaced the one-time ZIP import workflow with direct PHP validation CI.
- This is a source-import milestone, not approval for production deployment.

## 0.1.0-dev.1 — 2026-11-20

- Created a separate private repository for the PHP site handler.
- Documented the current Cloud Agent 1.5.0 Site Files API v2 client contract.
- Established repository boundaries and deployment safety requirements.

## Cloud Sandbox package 2.5.0 (2026-12-01)

- Добавлена аутентифицированная операция Site Files API v2 `db_initialize`.
- Первичная настройка создаёт только фиксированную таблицу `__dch_handler_operations`; произвольный SQL/DDL не принимается.
- Существующая таблица проверяется по схеме и движку InnoDB; несовместимая не модифицируется.
- Добавлено явное `create_test_table=true` для создания фиксированной `__dch_sandbox_test_records` на тестовой базе.
- Добавлена Python-обёртка `SiteFilesApiClient.db_initialize()` с обновлением capabilities после операции.
