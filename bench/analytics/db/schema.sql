CREATE TABLE analytics_events (
    id INTEGER PRIMARY KEY,
    batch_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    metric TEXT NOT NULL,
    value INTEGER NOT NULL,
    event_ts_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE ingest_batches (
    batch_id TEXT PRIMARY KEY,
    event_count INTEGER NOT NULL,
    value_sum INTEGER NOT NULL,
    accepted_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE console_commands (
    id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    value INTEGER NOT NULL,
    accepted_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE stream_tokens (
    token TEXT PRIMARY KEY,
    active INTEGER NOT NULL
) STRICT;
