-- @description: Add archived flag, backfill default priority in JSON metadata, and add JSON expression index

ALTER TABLE tasks
    ADD COLUMN archived BOOLEAN NOT NULL DEFAULT 0;

UPDATE tasks
SET meta_json = json_set(meta_json, '$.priority', COALESCE(json_extract(meta_json, '$.priority'), 'normal'));

CREATE INDEX idx_tasks_priority
    ON tasks (json_extract(meta_json, '$.priority'));

CREATE INDEX idx_tasks_project_archived
    ON tasks (project_id, archived, id);
