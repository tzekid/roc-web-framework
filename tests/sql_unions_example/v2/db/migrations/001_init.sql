-- @description: Create STRICT accounts (JSON tag union) and notifications (normalized discriminator-backed table tag union)

CREATE TABLE accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE,
    tier_json TEXT NOT NULL CHECK (json_valid(tier_json)),
    default_notification_id INTEGER
) STRICT;

CREATE TABLE notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    email_to TEXT,
    email_subject TEXT,
    webhook_url TEXT,
    webhook_retries INTEGER,
    webhook_active INTEGER CHECK (webhook_active IS NULL OR webhook_active IN (0, 1)),
    webhook_meta_json TEXT CHECK (webhook_meta_json IS NULL OR json_valid(webhook_meta_json)),
    created_at TEXT NOT NULL DEFAULT '2026-01-01T00:00:00.000Z'
) STRICT;

CREATE INDEX idx_notifications_account ON notifications (account_id, id);
