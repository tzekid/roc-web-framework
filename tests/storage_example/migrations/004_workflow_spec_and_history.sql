-- @description: Add typed nested JSON workflow spec column and append-only task_history audit table

ALTER TABLE tasks
    ADD COLUMN spec_json TEXT NOT NULL
    DEFAULT '{"labels":[],"priority":"Normal","reviewers":[],"state":"Queued"}'
    CHECK (json_valid(spec_json));

UPDATE tasks
SET spec_json = json_object(
    'labels', json(tags_json),
    'priority', CASE lower(COALESCE(json_extract(meta_json, '$.priority'), 'normal'))
        WHEN 'low' THEN 'Low'
        WHEN 'high' THEN 'High'
        WHEN 'critical' THEN 'Critical'
        ELSE 'Normal'
    END,
    'reviewers', json('[]'),
    'state', CASE WHEN done = 1 THEN
        json_object(
            'Completed',
            json_object(
                'actor', COALESCE(json_extract(meta_json, '$.completed_by'), 'migration'),
                'verified', json('true')
            )
        )
    ELSE 'Queued'
    END
);

CREATE TABLE task_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    event_kind TEXT NOT NULL,
    spec_snapshot_json TEXT NOT NULL CHECK (json_valid(spec_snapshot_json)),
    UNIQUE (task_id, event_kind)
);

CREATE TRIGGER trg_task_history_no_update
BEFORE UPDATE ON task_history
BEGIN
    SELECT RAISE(ABORT, 'task_history is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER trg_task_history_no_delete
BEFORE DELETE ON task_history
BEGIN
    SELECT RAISE(ABORT, 'task_history is append-only: DELETE is forbidden');
END;

INSERT OR IGNORE INTO task_history (task_id, event_kind, spec_snapshot_json)
SELECT id, 'migrated_v4', spec_json
FROM tasks
ORDER BY id ASC;

CREATE INDEX idx_task_history_task_id ON task_history (task_id, id);
