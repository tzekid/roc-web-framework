-- Deterministic, idempotent, append-only projection backfill transform.
-- Appends an audited checkpoint entry for every task that does not yet have one.

INSERT OR IGNORE INTO task_history (task_id, event_kind, spec_snapshot_json)
SELECT
    t.id,
    'checkpoint_v1',
    json_object(
        'labels', json(COALESCE(json_extract(t.spec_json, '$.labels'), '[]')),
        'priority', COALESCE(json_extract(t.spec_json, '$.priority'), 'Normal'),
        'reviewers', json(COALESCE(json_extract(t.spec_json, '$.reviewers'), '[]')),
        'state', json(t.spec_json -> '$.state')
    )
FROM tasks t
ORDER BY t.id ASC;
