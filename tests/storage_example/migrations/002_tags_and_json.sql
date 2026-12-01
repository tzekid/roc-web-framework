-- @description: Add JSON metadata and tags columns with native SQLite JSON validation and summary view

ALTER TABLE tasks
    ADD COLUMN meta_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(meta_json));

ALTER TABLE tasks
    ADD COLUMN tags_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tags_json));

CREATE VIEW task_json_overview AS
SELECT
    t.id,
    t.project_id,
    t.title,
    t.done,
    json_extract(t.meta_json, '$.priority') AS priority,
    json_array_length(t.tags_json) AS tag_count
FROM tasks t;
