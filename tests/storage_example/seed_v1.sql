INSERT INTO projects (slug, name, created_at)
VALUES ('core', 'Core Framework', '2026-01-01T00:00:00.000Z');

INSERT INTO projects (slug, name, created_at)
VALUES ('docs', 'Documentation', '2026-01-01T00:00:01.000Z');

INSERT INTO tasks (project_id, title, done, notes, estimate_hours, attachment, created_at)
VALUES (1, 'Build SQLite storage engine', 1, 'WAL + bounded reader pool', 6.5, X'DEADBEEF', '2026-01-01T00:01:00.000Z');

INSERT INTO tasks (project_id, title, done, notes, estimate_hours, attachment, created_at)
VALUES (1, 'Add migration rehearsal', 0, NULL, 3.0, NULL, '2026-01-01T00:02:00.000Z');

INSERT INTO tasks (project_id, title, done, notes, estimate_hours, attachment, created_at)
VALUES (2, 'Write storage docs', 0, 'Include generated example', NULL, NULL, '2026-01-01T00:03:00.000Z');
