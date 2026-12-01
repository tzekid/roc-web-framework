-- Annotated named queries for the task tracker example.
-- Checked at build time against the migrated SQLite schema by tools/db.py.

-- Nested JSON and tagged-union domain types stored in SQLite JSON columns:
-- type: Priority = [Low, Normal, High, Critical]
-- type: Assignee = { handle : Str, team : Str }
-- type: WorkflowState = [Queued, InProgress({ owner : Assignee, attempt : I64 }), Blocked({ reason : Str, blockers : List(I64) }), Completed({ actor : Str, verified : Bool })]
-- type: TaskSpec = { priority : Priority, state : WorkflowState, labels : List(Str), reviewers : List(Assignee) }

-- name: create_project :one_exec
-- doc: Insert a project and return the persisted row.
-- param: slug Str
-- param: name Str
INSERT INTO projects (slug, name)
VALUES (:slug, :name)
RETURNING id, slug, name;

-- name: get_project_by_slug :one
-- doc: Look up a project by its unique slug.
-- param: slug Str
SELECT id, slug, name, created_at
FROM projects
WHERE slug = :slug;

-- name: create_task :one_exec
-- doc: Insert a new task with JSON metadata, tags, optional estimate, and optional binary attachment.
-- param: project_id I64
-- param: title Str
-- param: notes NullStr
-- param: estimate_hours NullF64
-- param: attachment NullBlob
-- param: meta_json Json
-- param: tags_json Json
INSERT INTO tasks (project_id, title, notes, estimate_hours, attachment, meta_json, tags_json)
VALUES (:project_id, :title, :notes, :estimate_hours, :attachment, json(:meta_json), json(:tags_json))
RETURNING id, project_id, title, done, archived, notes, estimate_hours, attachment, meta_json, tags_json;

-- name: get_task_by_id :one
-- doc: Fetch a single task along with extracted JSON priority and tag count.
-- param: id I64
-- col: priority NullStr
-- col: tag_count I64
SELECT
    t.id,
    t.project_id,
    t.title,
    t.done,
    t.archived,
    t.notes,
    t.estimate_hours,
    t.attachment,
    json_extract(t.meta_json, '$.priority') AS priority,
    json_array_length(t.tags_json) AS tag_count,
    t.tags_json
FROM tasks t
WHERE t.id = :id;

-- name: list_project_tasks :many
-- doc: List non-archived tasks for a project filtered by completion state.
-- param: project_id I64
-- param: done Bool
-- param: limit I64
-- col: priority NullStr
-- col: tag_count I64
SELECT
    id,
    title,
    done,
    notes,
    json_extract(meta_json, '$.priority') AS priority,
    json_array_length(tags_json) AS tag_count
FROM tasks
WHERE project_id = :project_id
  AND archived = 0
  AND done = :done
ORDER BY id ASC
LIMIT :limit;

-- name: list_tasks_by_tag :many
-- doc: Find tasks carrying a given tag using native SQLite json_each().
-- param: tag Str
-- col: priority NullStr
SELECT DISTINCT
    t.id,
    t.project_id,
    t.title,
    t.done,
    json_extract(t.meta_json, '$.priority') AS priority
FROM tasks t, json_each(t.tags_json) je
WHERE je.value = :tag
  AND t.archived = 0
ORDER BY t.id ASC;

-- name: project_summary_json :one
-- doc: Aggregate a project and its tasks into a JSON summary document using native SQLite JSON functions.
-- param: project_id I64
-- col: summary_json Str
SELECT
    p.id,
    p.slug,
    json_object(
        'project', p.name,
        'total_tasks', COUNT(t.id),
        'done_tasks', COALESCE(SUM(CASE WHEN t.done = 1 THEN 1 ELSE 0 END), 0),
        'titles', json_group_array(t.title)
    ) AS summary_json
FROM projects p
LEFT JOIN tasks t ON t.project_id = p.id AND t.archived = 0
WHERE p.id = :project_id
GROUP BY p.id, p.slug, p.name;

-- name: complete_task :exec
-- doc: Mark a task complete and stamp actor into its JSON metadata via json_set().
-- param: id I64
-- param: actor Str
UPDATE tasks
SET done = 1,
    meta_json = json_set(meta_json, '$.completed_by', :actor)
WHERE id = :id;

-- name: archive_completed_tasks :many_exec
-- doc: Archive all completed tasks for a project and return their IDs and titles.
-- param: project_id I64
UPDATE tasks
SET archived = 1
WHERE project_id = :project_id
  AND done = 1
  AND archived = 0
RETURNING id, title;

-- name: count_open_tasks :one
-- doc: Count all active, uncompleted tasks across all projects.
-- col: open_count I64
SELECT COUNT(*) AS open_count
FROM tasks
WHERE done = 0 AND archived = 0;

-- name: update_task_spec :one_exec
-- doc: Update a task's nested JSON workflow specification (including tagged WorkflowState union).
-- param: id I64
-- param: spec Json(TaskSpec)
-- col: spec_json Json(TaskSpec)
UPDATE tasks
SET spec_json = json(:spec)
WHERE id = :id
RETURNING id, title, spec_json;

-- name: get_task_spec :one
-- doc: Fetch a task's strongly typed nested TaskSpec and optional latest snapshot WorkflowState.
-- param: id I64
-- col: spec_json Json(TaskSpec)
-- col: last_state_json NullJson(WorkflowState)
SELECT
    t.id,
    t.title,
    t.spec_json,
    (
        SELECT h.spec_snapshot_json -> '$.state'
        FROM task_history h
        WHERE h.task_id = t.id
        ORDER BY h.id DESC
        LIMIT 1
    ) AS last_state_json
FROM tasks t
WHERE t.id = :id;

-- name: list_tasks_with_spec :many
-- doc: List all active tasks with their typed nested TaskSpec decoded directly into Roc records and tag unions.
-- param: project_id I64
-- col: spec_json Json(TaskSpec)
SELECT id, title, spec_json
FROM tasks
WHERE project_id = :project_id
  AND archived = 0
ORDER BY id ASC;

-- name: append_task_history :one_exec
-- doc: Append an immutable audit snapshot into the append-only task_history table.
-- param: task_id I64
-- param: event_kind Str
-- param: spec_snapshot Json(TaskSpec)
-- col: spec_snapshot_json Json(TaskSpec)
INSERT INTO task_history (task_id, event_kind, spec_snapshot_json)
VALUES (:task_id, :event_kind, json(:spec_snapshot))
RETURNING id, task_id, event_kind, spec_snapshot_json;

-- name: list_task_history :many
-- doc: Read the append-only task_history audit log for a task in chronological order.
-- param: task_id I64
-- col: spec_snapshot_json Json(TaskSpec)
SELECT id, task_id, event_kind, spec_snapshot_json
FROM task_history
WHERE task_id = :task_id
ORDER BY id ASC;
