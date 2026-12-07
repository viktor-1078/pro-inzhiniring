-- Created automatically by the authenticated db_initialize operation on first setup.
-- Manual installation is only a fallback for older handlers.
-- The table is deliberately separate from ordinary content tables.
-- Its row is inserted/updated inside the same InnoDB transaction as the requested DML,
-- so a retry can safely return the first committed response instead of repeating writes.

CREATE TABLE IF NOT EXISTS `__dch_handler_operations` (
    `operation_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `payload_sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `operation_name` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    `result_json` LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
    `created_at` DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (`operation_id`),
    KEY `idx_dch_handler_operations_created_at` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
