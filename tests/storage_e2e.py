#!/usr/bin/env python3
"""
End-to-end test suite for the Roc web framework SQLite storage layer:
  - Compiles & executes the portable libuv C suite (tests/storage_c_test.c),
    including single-statement authorizer enforcement, collision-resistant
    SHA-256 digests, statement duration/row/byte caps, bounded read/write
    wait queues with deadlines, multi-threaded stress, and seeded SQLite
    disk fault injection VFS tests
  - Drives native/storage.c via ctypes for benign writing, idempotent replay,
    restart durability, v1 -> v4 schema upgrades, rehearsal, backup/restore,
    and cursor/gap/reset semantics
  - Verifies build-time bad-SQL detection, ledger drift rejection, strict
    append-only schema rehearsal, deterministic append-only transforms, and
    seeded corrupted-file restore rejection in tools/db.py
  - Verifies Roc 0.1.0 compilation (roc check) and live C-to-Roc JSON wire
    round-trip decoding/encoding (roc test) including advanced nested JSON
    records and multi-variant tag unions
  - Verifies native Windows x64 and Linux x64 musl cross-compilation gates
"""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import random
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
NATIVE_C = REPO_ROOT / "native" / "storage.c"
C_TEST_SRC = REPO_ROOT / "tests" / "storage_c_test.c"
DB_TOOL = REPO_ROOT / "tools" / "db.py"
PLATFORM_DB_ROC = REPO_ROOT / "platform" / "Db.roc"
EXAMPLE_DIR = REPO_ROOT / "tests" / "storage_example"
MIGRATIONS_DIR = EXAMPLE_DIR / "migrations"
QUERIES_SQL = EXAMPLE_DIR / "queries.sql"
LEDGER_JSON = EXAMPLE_DIR / "schema.ledger.json"
SEED_V1_SQL = EXAMPLE_DIR / "seed_v1.sql"
TRANSFORM_SQL = EXAMPLE_DIR / "transform_backfill_history.sql"
GENERATED_ROC = EXAMPLE_DIR / "TaskQueries.roc"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import db as db_tool  # noqa: E402


def pkg_config_flags(*pkgs: str) -> tuple[list[str], list[str]]:
    cflags: list[str] = []
    libs: list[str] = []
    r_c = subprocess.run(["pkg-config", "--cflags", *pkgs], capture_output=True, text=True)
    if r_c.returncode == 0:
        cflags = shlex.split(r_c.stdout)
    r_l = subprocess.run(["pkg-config", "--libs", *pkgs], capture_output=True, text=True)
    if r_l.returncode == 0:
        libs = shlex.split(r_l.stdout)
    else:
        libs = ["-luv", "-lsqlite3"]
    return cflags, libs


class NativeStorageBridge:
    """Thin ctypes binding directly to native/storage.c's C contract."""

    def __init__(self, shared_lib_path: Path) -> None:
        self._lib = ctypes.CDLL(str(shared_lib_path))
        self._lib.rf_storage.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        self._lib.rf_storage.restype = ctypes.c_void_p
        self._lib.rf_storage_free.argtypes = [ctypes.c_void_p]
        self._lib.rf_storage_free.restype = None
        self._lib.rf_storage_shutdown.argtypes = []
        self._lib.rf_storage_shutdown.restype = None

    def call_raw(self, operation: str, payload: dict | str | None = None) -> str:
        if payload is None:
            raw_in = b"{}"
        elif isinstance(payload, str):
            raw_in = payload.encode("utf-8")
        else:
            raw_in = json.dumps(payload).encode("utf-8")
        ptr = self._lib.rf_storage(operation.encode("utf-8"), raw_in)
        if not ptr:
            raise AssertionError(f"rf_storage({operation!r}) returned NULL")
        try:
            return ctypes.string_at(ptr).decode("utf-8")
        finally:
            self._lib.rf_storage_free(ptr)

    def call(self, operation: str, payload: dict | str | None = None) -> dict:
        return json.loads(self.call_raw(operation, payload))

    def shutdown(self) -> None:
        self._lib.rf_storage_shutdown()


def run_cli(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [sys.executable, str(DB_TOOL), *args],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"tools/db.py {' '.join(args)} failed (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def roc_escape(s: str) -> str:
    return (
        s.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
        .replace("${", "\\${")
    )


class StorageE2ETests(unittest.TestCase):
    _build_dir: tempfile.TemporaryDirectory[str]
    _bridge: NativeStorageBridge
    _uv_cflags: list[str]
    _uv_libs: list[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls._build_dir = tempfile.TemporaryDirectory(prefix="rf_storage_e2e_build_")
        cls._uv_cflags, cls._uv_libs = pkg_config_flags("libuv")
        bdir = Path(cls._build_dir.name)
        ext = ".dylib" if sys.platform == "darwin" else ".so"
        shlib = bdir / f"libstorage{ext}"
        cmd = [
            "cc",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wpedantic",
            "-O2",
            "-fPIC",
            "-shared",
            *cls._uv_cflags,
            str(NATIVE_C),
            *cls._uv_libs,
            "-lsqlite3",
            "-o",
            str(shlib),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Failed to compile storage shared library:\n{res.stderr}")
        cls._bridge = NativeStorageBridge(shlib)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._bridge.shutdown()
        cls._build_dir.cleanup()

    def tearDown(self) -> None:
        self._bridge.shutdown()

    # ------------------------------------------------------------------
    # 1. Native portable C suite (authorizer, limits, queues, fault VFS)
    # ------------------------------------------------------------------
    def test_01_native_c_suite(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rf_ctest_bin_") as td:
            exe = Path(td) / "storage_c_test"
            compile_res = subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wpedantic",
                    "-Wshadow",
                    "-O2",
                    *self._uv_cflags,
                    str(NATIVE_C),
                    str(C_TEST_SRC),
                    *self._uv_libs,
                    "-lsqlite3",
                    "-o",
                    str(exe),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(compile_res.returncode, 0, compile_res.stderr)
            run_res = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run_res.returncode, 0, run_res.stdout + run_res.stderr)
            self.assertIn("ALL", run_res.stdout)
            self.assertIn("PASSED", run_res.stdout)

    # ------------------------------------------------------------------
    # 2. Benign Writing, Idempotent Replay, Authorizer & Restart Durability
    # ------------------------------------------------------------------
    def test_02_e2e_writing_replay_and_restart_durability(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rf_e2e_write_") as td:
            db_path = Path(td) / "tasks.sqlite"
            run_cli("migrate", "--db", str(db_path), "--migrations", str(MIGRATIONS_DIR))

            os.environ["ROC_WEB_DB"] = str(db_path)
            os.environ["ROC_WEB_DB_MAX_READERS"] = "4"

            info = self._bridge.call("db.info")
            self.assertIn("ok", info)
            self.assertEqual(info["ok"]["schema_version"], 4)
            self.assertEqual(info["ok"]["journal_mode"], "wal")
            initial_epoch = info["ok"]["epoch"]

            cmd_payload = {
                "idempotency": {"scope": "projects:bootstrap", "key": "req-bootstrap-001"},
                "expected_revision": 0,
                "statements": [
                    {
                        "sql": "INSERT INTO projects (slug, name) VALUES (:slug, :name) RETURNING id, slug, name",
                        "params": {"slug": "web", "name": "Roc Web"},
                    },
                    {
                        "sql": (
                            "INSERT INTO tasks (project_id, title, notes, estimate_hours, attachment, meta_json, tags_json) "
                            "VALUES (1, :title, :notes, :est, :att, json(:meta), json(:tags)) RETURNING id, title"
                        ),
                        "params": {
                            "title": "Ship durable storage",
                            "notes": "WAL + idempotency + events",
                            "est": 4.5,
                            "att": {"$type": "blob", "hex": "deadbeef"},
                            "meta": {"$type": "json", "value": '{"priority":"high","owner":"core"}'},
                            "tags": {"$type": "json", "value": '["storage","sqlite","v1"]'},
                        },
                    },
                ],
                "events": [
                    {
                        "stream": "projects",
                        "type": "project.created",
                        "entity_id": "1",
                        "payload": {"slug": "web", "name": "Roc Web"},
                    },
                    {
                        "stream": "tasks",
                        "type": "task.created",
                        "entity_id": "1",
                        "payload": {"project_id": 1, "title": "Ship durable storage", "priority": "high"},
                    },
                ],
            }

            r1 = self._bridge.call("db.command", cmd_payload)
            self.assertIn("ok", r1, r1)
            self.assertFalse(r1["ok"]["replayed"])
            self.assertEqual(r1["ok"]["revision"], 2)
            self.assertEqual(len(r1["ok"]["events"]), 2)
            digest1 = r1["ok"]["digest"]

            # Exact replay with reordered JSON keys -> replayed=True, zero duplicate rows/events
            r2 = self._bridge.call("db.command", json.dumps(cmd_payload, sort_keys=False))
            self.assertTrue(r2["ok"]["replayed"])
            self.assertEqual(r2["ok"]["revision"], 2)
            self.assertEqual(r2["ok"]["digest"], digest1)

            # Mutated payload with same (scope, key) -> idempotency_conflict
            mutated = json.loads(json.dumps(cmd_payload))
            mutated["statements"][0]["params"]["name"] = "Different Name"
            r_conflict = self._bridge.call("db.command", mutated)
            self.assertIn("error", r_conflict)
            self.assertTrue(r_conflict["error"].startswith("idempotency_conflict:"))

            # Out-of-band COMMIT inside atomic command is denied and rolls back earlier statement
            r_oob = self._bridge.call(
                "db.command",
                {
                    "statements": [
                        {"sql": "INSERT INTO projects (slug, name) VALUES ('temp-rollback', 'Temp')"},
                        {"sql": "COMMIT"},
                    ]
                },
            )
            self.assertIn("error", r_oob)
            self.assertTrue(r_oob["error"].startswith("authorizer_denied:"))
            chk_oob = self._bridge.call(
                "db.query_one",
                {"sql": "SELECT id FROM projects WHERE slug = 'temp-rollback'"},
            )
            self.assertFalse(chk_oob["ok"]["found"])

            # Simulate full host restart: shutdown all handles, then lazily reopen the same DB file
            self._bridge.shutdown()
            os.environ["ROC_WEB_DB"] = str(db_path)

            info_after = self._bridge.call("db.info")
            self.assertEqual(info_after["ok"]["epoch"], initial_epoch)
            self.assertEqual(info_after["ok"]["head_revision"], 2)

            # Replay AFTER restart STILL returns replayed=True!
            r3 = self._bridge.call("db.command", cmd_payload)
            self.assertTrue(r3["ok"]["replayed"])
            self.assertEqual(r3["ok"]["revision"], 2)
            self.assertEqual(r3["ok"]["digest"], digest1)

            evs = self._bridge.call(
                "db.events",
                {"cursor": {"epoch": initial_epoch, "revision": 0}, "limit": 10},
            )
            self.assertEqual(evs["ok"]["status"], "ok")
            self.assertEqual([e["revision"] for e in evs["ok"]["events"]], [1, 2])

    # ------------------------------------------------------------------
    # 3. E2E Schema Upgrade (v1 -> v4), Rehearsal, Backup/Restore & Gap/Reset
    # ------------------------------------------------------------------
    def test_03_e2e_upgrade_rehearsal_backup_restore_and_gap_reset(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rf_e2e_upgrade_") as td:
            tdir = Path(td)
            live_db = tdir / "prod.sqlite"
            backup_v1 = tdir / "prod_v1.backup.sqlite"
            cli_backup = tdir / "cli_backup.sqlite"

            # Provision production DB at schema version 1
            run_cli("migrate", "--db", str(live_db), "--migrations", str(MIGRATIONS_DIR), "--target", "1")
            os.environ["ROC_WEB_DB"] = str(live_db)

            seed_cmd = self._bridge.call(
                "db.command",
                {
                    "idempotency": {"scope": "v1:seed", "key": "seed-1"},
                    "statements": [
                        {
                            "sql": (
                                "INSERT INTO projects (slug, name, created_at) "
                                "VALUES ('alpha', 'Alpha App', '2026-01-01T00:00:00.000Z')"
                            )
                        },
                        {
                            "sql": (
                                "INSERT INTO tasks (project_id, title, done, notes, estimate_hours, attachment, created_at) "
                                "VALUES (1, 'Legacy v1 task', 1, 'created on v1', 2.25, :att, '2026-01-01T00:01:00.000Z')"
                            ),
                            "params": {"att": {"$type": "blob", "hex": "aabbcc"}},
                        },
                        {
                            "sql": (
                                "INSERT INTO tasks (project_id, title, done, notes, created_at) "
                                "VALUES (1, 'Open v1 task', 0, NULL, '2026-01-01T00:02:00.000Z')"
                            )
                        },
                    ],
                    "events": [
                        {"stream": "projects", "type": "project.created", "entity_id": "1", "payload": {"slug": "alpha"}},
                        {"stream": "tasks", "type": "task.created", "entity_id": "1", "payload": {"title": "Legacy v1 task"}},
                        {"stream": "tasks", "type": "task.created", "entity_id": "2", "payload": {"title": "Open v1 task"}},
                    ],
                },
            )
            self.assertIn("ok", seed_cmd, seed_cmd)
            self.assertEqual(seed_cmd["ok"]["revision"], 3)

            snap = self._bridge.call("db.query", {"sql": "SELECT id, title FROM tasks ORDER BY id"})
            self.assertEqual(snap["ok"]["row_count"], 2)
            v1_cursor = snap["ok"]["cursor"]

            # Take verified hot online backup at v1 BEFORE upgrading
            bk = self._bridge.call("db.backup", {"path": str(backup_v1), "verify": True})
            self.assertTrue(bk["ok"]["verified"])
            self.assertEqual(bk["ok"]["schema_version"], 1)

            # Rehearse upgrade v1 -> v4 safely with strict append-only & determinism checks
            reh = run_cli(
                "rehearse",
                "--migrations",
                str(MIGRATIONS_DIR),
                "--from-db",
                str(live_db),
                "--queries",
                str(QUERIES_SQL),
                "--ledger",
                str(LEDGER_JSON),
                "--strict-append-only",
                "--json",
            )
            reh_data = json.loads(reh.stdout)
            self.assertTrue(reh_data["ok"])
            self.assertTrue(reh_data["clean_rehearsal"]["deterministic"])
            self.assertTrue(reh_data["clean_rehearsal"]["all_append_only"])
            self.assertTrue(reh_data["upgrade_rehearsal"]["deterministic"])
            self.assertEqual(reh_data["upgrade_rehearsal"]["from_version"], 1)
            self.assertEqual(reh_data["upgrade_rehearsal"]["to_version"], 4)
            self.assertEqual(reh_data["upgrade_rehearsal"]["applied"], [2, 3, 4])
            self.assertEqual(reh_data["upgrade_rehearsal"]["row_counts_after"]["task_history"], 2)

            # Live DB is STILL untouched at v1
            self.assertEqual(self._bridge.call("db.info")["ok"]["schema_version"], 1)

            # Upgrade live DB from v1 -> v4 via rf_storage("db.migrate")
            migrations = db_tool.load_migrations(MIGRATIONS_DIR)
            mig_payload = {
                "migrations": [
                    {
                        "version": m.version,
                        "name": m.name,
                        "checksum": m.checksum,
                        "statements": list(m.statements),
                    }
                    for m in migrations
                ]
            }
            up = self._bridge.call("db.migrate", mig_payload)
            self.assertEqual(up["ok"]["already_applied"], [1])
            self.assertEqual(up["ok"]["applied"], [2, 3, 4])
            self.assertEqual(up["ok"]["schema_version"], 4)

            # Replay of db.migrate is a no-op
            up2 = self._bridge.call("db.migrate", mig_payload)
            self.assertEqual(up2["ok"]["applied"], [])
            self.assertEqual(up2["ok"]["already_applied"], [1, 2, 3, 4])

            # Verify v4 append-only task_history backfilled both rows and blocks UPDATE/DELETE via trigger
            hist = self._bridge.call("db.query", {"sql": "SELECT task_id, event_kind FROM task_history ORDER BY id"})
            self.assertEqual(hist["ok"]["row_count"], 2)
            self.assertEqual([r["event_kind"] for r in hist["ok"]["rows"]], ["migrated_v4", "migrated_v4"])

            upd_deny = self._bridge.call("db.exec", {"sql": "UPDATE task_history SET event_kind = 'x' WHERE id = 1"})
            self.assertIn("error", upd_deny)
            self.assertIn("append-only", upd_deny["error"])

            del_deny = self._bridge.call("db.exec", {"sql": "DELETE FROM task_history WHERE id = 1"})
            self.assertIn("error", del_deny)
            self.assertIn("append-only", del_deny["error"])

            # Emit 2 post-upgrade events (revisions 4 & 5), then prune -> GAP
            post = self._bridge.call(
                "db.command",
                {
                    "statements": [
                        {
                            "sql": "UPDATE tasks SET tags_json = json(:tags) WHERE id = 2",
                            "params": {"tags": '["upgraded","v4"]'},
                        }
                    ],
                    "events": [
                        {"stream": "tasks", "type": "task.tagged", "entity_id": "2", "payload": {"tags": ["upgraded", "v4"]}},
                        {"stream": "tasks", "type": "task.indexed", "entity_id": "2", "payload": {"ok": True}},
                    ],
                },
            )
            self.assertEqual(post["ok"]["revision"], 5)

            pruned = self._bridge.call("db.prune_events", {"keep_last": 1})
            self.assertEqual(pruned["ok"]["deleted"], 4)
            self.assertEqual(pruned["ok"]["min_available_revision"], 5)

            gap_res = self._bridge.call("db.events", {"cursor": v1_cursor, "limit": 10})
            self.assertEqual(gap_res["ok"]["status"], "gap")
            self.assertEqual(gap_res["ok"]["gap_from"], 4)
            self.assertEqual(gap_res["ok"]["gap_to"], 4)

            # CLI backup & restore check
            bk_cli = json.loads(run_cli("backup", "--db", str(live_db), "--out", str(cli_backup), "--json").stdout)
            self.assertTrue(bk_cli["verified"])
            self.assertEqual(bk_cli["schema_version"], 4)

            # Seeded disk-corruption rejection:
            # 1) Truncated SQLite file rejected by integrity_check
            raw_bk = bytearray(backup_v1.read_bytes())
            trunc_path = tdir / "truncated.sqlite"
            trunc_path.write_bytes(bytes(raw_bk[: len(raw_bk) // 3]))
            r_trunc = self._bridge.call("db.restore", {"path": str(trunc_path), "verify": True})
            self.assertIn("error", r_trunc)

            # 2) Seeded corruption of SQLite B-tree page headers rejected by PRAGMA integrity_check
            rng = random.Random(0x5EEDBACE)
            hdr_corrupt = bytearray(raw_bk)
            page_size = 4096
            for page_off in range(page_size, len(hdr_corrupt), page_size):
                hdr_corrupt[page_off + rng.randrange(0, 8)] ^= 0xFF
            hdr_corrupt_path = tdir / "btree_corrupt.sqlite"
            hdr_corrupt_path.write_bytes(bytes(hdr_corrupt))
            r_hdr = self._bridge.call("db.restore", {"path": str(hdr_corrupt_path), "verify": True})
            self.assertIn("error", r_hdr)
            cli_hdr = run_cli("restore", "--db", str(tdir / "target.sqlite"), "--from", str(hdr_corrupt_path), check=False)
            self.assertNotEqual(cli_hdr.returncode, 0)

            # 3) Even a single-bit flip anywhere in the file is rejected by expected_sha256!
            single_flip = bytearray(raw_bk)
            single_flip[rng.randrange(100, len(single_flip))] ^= 0x01
            flip_path = tdir / "single_bitflip.sqlite"
            flip_path.write_bytes(bytes(single_flip))
            r_sha = self._bridge.call(
                "db.restore",
                {"path": str(flip_path), "verify": True, "expected_sha256": bk["ok"]["sha256"]},
            )
            self.assertIn("error", r_sha)
            self.assertIn("restore_checksum_mismatch", r_sha["error"])
            cli_sha = run_cli(
                "restore",
                "--db",
                str(tdir / "target2.sqlite"),
                "--from",
                str(flip_path),
                "--expected-sha256",
                bk["ok"]["sha256"],
                check=False,
            )
            self.assertNotEqual(cli_sha.returncode, 0)

            # Valid restore of v1 backup rotates epoch -> RESET on v1_cursor
            rst = self._bridge.call(
                "db.restore",
                {"path": str(backup_v1), "verify": True, "rotate_epoch": True},
            )
            self.assertEqual(rst["ok"]["schema_version"], 1)
            self.assertNotEqual(rst["ok"]["epoch"], v1_cursor["epoch"])

            reset_res = self._bridge.call("db.events", {"cursor": v1_cursor, "limit": 10})
            self.assertEqual(reset_res["ok"]["status"], "reset")
            self.assertEqual(reset_res["ok"]["reason"], "epoch_mismatch")

            # CLI restore round-trip to fresh target DB
            restored_cli_db = tdir / "restored_cli.sqlite"
            rst_cli = json.loads(
                run_cli("restore", "--db", str(restored_cli_db), "--from", str(cli_backup), "--json").stdout
            )
            self.assertTrue(rst_cli["verified"])
            self.assertEqual(rst_cli["schema_version"], 4)
            self.assertNotEqual(rst_cli["epoch"], bk_cli["epoch"])

    # ------------------------------------------------------------------
    # 4. Build-Time Bad SQL, Bad Annotations & Ledger Drift Detection
    # ------------------------------------------------------------------
    def test_04_bad_sql_and_ledger_drift_detection(self) -> None:
        bad_query_cases = [
            ("syntax_error", "-- name: bad_syntax :many\nSELEC id FROM tasks;\n"),
            ("unknown_table", "-- name: bad_table :many\nSELECT id FROM nonexistent_table;\n"),
            ("unknown_column", "-- name: bad_col :many\nSELECT bogus_col FROM tasks;\n"),
            ("unknown_json_fn", "-- name: bad_json_fn :many\nSELECT json_bogus(meta_json) AS p FROM tasks;\n"),
            ("bad_json_object_odd_args", "-- name: bad_json_obj :one\nSELECT json_object('only_key') AS obj;\n"),
            ("undeclared_param", "-- name: missing_param :one\nSELECT id FROM tasks WHERE id = :id;\n"),
            (
                "unused_param",
                "-- name: extra_param :one\n-- param: id I64\n-- param: unused Str\nSELECT id FROM tasks WHERE id = :id;\n",
            ),
            (
                "undeclared_json_type",
                "-- name: bad_jtype :one\n-- param: id I64\n-- col: spec_json Json(UnknownType)\nSELECT spec_json FROM tasks WHERE id = :id;\n",
            ),
            ("positional_param_rejected", "-- name: pos_param :one\nSELECT id FROM tasks WHERE id = ?;\n"),
            ("write_tagged_as_read", "-- name: bad_kind :many\n-- param: id I64\nDELETE FROM tasks WHERE id = :id;\n"),
            ("read_tagged_as_exec", "-- name: bad_exec :exec\nSELECT id FROM tasks;\n"),
            (
                "exec_returning_rows",
                "-- name: bad_ret :exec\n-- param: slug Str\n-- param: name Str\nINSERT INTO projects (slug, name) VALUES (:slug, :name) RETURNING id;\n",
            ),
            ("unaliased_expression", "-- name: no_alias :one\nSELECT COUNT(*) FROM tasks;\n"),
            (
                "invalid_col_override",
                "-- name: bad_override :one\n-- col: nonexistent I64\nSELECT id FROM tasks LIMIT 1;\n",
            ),
            ("multi_statement_query", "-- name: stacked :exec\nDELETE FROM tasks; DELETE FROM projects;\n"),
        ]

        with tempfile.TemporaryDirectory(prefix="rf_bad_sql_") as td:
            tdir = Path(td)
            for case_name, sql_text in bad_query_cases:
                with self.subTest(case=case_name):
                    qpath = tdir / f"{case_name}.sql"
                    qpath.write_text(sql_text, encoding="utf-8")
                    res = run_cli(
                        "check",
                        "--migrations",
                        str(MIGRATIONS_DIR),
                        "--queries",
                        str(qpath),
                        check=False,
                    )
                    self.assertNotEqual(res.returncode, 0, f"Expected '{case_name}' to fail check")
                    self.assertIn("error:", res.stderr.lower())

            # Ledger drift detection when a recorded migration is altered
            tampered_migs = tdir / "migrations"
            shutil.copytree(MIGRATIONS_DIR, tampered_migs)
            m1 = tampered_migs / "001_init.sql"
            m1.write_text(m1.read_text(encoding="utf-8") + "\n-- tampered\n", encoding="utf-8")
            drift_res = run_cli("ledger", "--migrations", str(tampered_migs), "--file", str(LEDGER_JSON), check=False)
            self.assertNotEqual(drift_res.returncode, 0)
            self.assertIn("checksum changed", drift_res.stderr)

            # Duplicate migration version detection
            dup_migs = tdir / "dup_migrations"
            shutil.copytree(MIGRATIONS_DIR, dup_migs)
            (dup_migs / "001_duplicate.sql").write_text("CREATE TABLE x (id INT);\n", encoding="utf-8")
            dup_res = run_cli("check", "--migrations", str(dup_migs), check=False)
            self.assertNotEqual(dup_res.returncode, 0)
            self.assertIn("Duplicate migration version", dup_res.stderr)

    # ------------------------------------------------------------------
    # 5. Roc 0.1.0 Compile + Live C->Roc Wire Round-Trip (incl. Nested JSON & Tag Unions)
    # ------------------------------------------------------------------
    def test_05_roc_0_1_0_compile_and_live_wire_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rf_e2e_roc_") as td:
            tdir = Path(td)

            # A. Verify generated TaskQueries.roc matches checked-in file byte-for-byte
            regen_out = tdir / "TaskQueries.roc"
            run_cli(
                "generate",
                "--migrations",
                str(MIGRATIONS_DIR),
                "--queries",
                str(QUERIES_SQL),
                "--ledger",
                str(LEDGER_JSON),
                "--db-import",
                "pf.Db",
                "--out",
                str(regen_out),
            )
            self.assertEqual(
                regen_out.read_text(encoding="utf-8"),
                GENERATED_ROC.read_text(encoding="utf-8"),
                "Checked-in tests/storage_example/TaskQueries.roc is out of sync with tools/db.py generate",
            )

            # B. Verify `roc check` passes against platform/Db.roc + TaskQueries.roc
            plat_dir = tdir / "platform"
            app_dir = tdir / "app"
            plat_dir.mkdir()
            app_dir.mkdir()
            shutil.copy(PLATFORM_DB_ROC, plat_dir / "Db.roc")
            (plat_dir / "Host.roc").write_text("Host :: [].{\n    perform! : Str, Str => Str\n}\n", encoding="utf-8")
            (plat_dir / "main.roc").write_text(
                'platform ""\n'
                "    requires {} { main! : () => Str }\n"
                "    exposes [Db]\n"
                "    packages {}\n"
                '    provides { "main_for_host": main_for_host! }\n'
                "    targets: {\n"
                "        arm64mac: { inputs: [app] },\n"
                "    }\n\n"
                "import Db\n\n"
                "main_for_host! : () => Str\n"
                "main_for_host! = || main!()\n",
                encoding="utf-8",
            )
            shutil.copy(GENERATED_ROC, app_dir / "TaskQueries.roc")
            (app_dir / "main.roc").write_text(
                'app [main!] { pf: platform "../platform/main.roc" }\n\n'
                "import pf.Db\n"
                "import TaskQueries\n\n"
                "main! : () => Str\n"
                "main! = || {\n"
                "    _ = Db.migrate!(TaskQueries.migrations)\n"
                "    spec : TaskQueries.TaskSpec\n"
                "    spec = {\n"
                "        priority: High,\n"
                '        state: InProgress({ owner: { handle: "alice", team: "storage" }, attempt: 2 }),\n'
                '        labels: ["win64", "sqlite"],\n'
                '        reviewers: [{ handle: "bob", team: "runtime" }],\n'
                "    }\n"
                "    _ = TaskQueries.update_task_spec!({ id: 1, spec })\n"
                "    _ = TaskQueries.get_task_spec!({ id: 1 })\n"
                "    _ = TaskQueries.list_tasks_with_spec!({ project_id: 1 })\n"
                '    _ = TaskQueries.append_task_history!({ task_id: 1, event_kind: "started", spec_snapshot: spec })\n'
                "    _ = TaskQueries.list_task_history!({ task_id: 1 })\n"
                '    "ok"\n'
                "}\n",
                encoding="utf-8",
            )
            chk = subprocess.run(["roc", "check", str(app_dir / "main.roc")], capture_output=True, text=True, timeout=15)
            self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)

            # C. Execute REAL queries on native/storage.c (including nested JSON + tag unions!)
            db_path = tdir / "wire.sqlite"
            os.environ["ROC_WEB_DB"] = str(db_path)

            migrations = db_tool.load_migrations(MIGRATIONS_DIR)
            raw_migrate = self._bridge.call_raw(
                "db.migrate",
                {
                    "migrations": [
                        {
                            "version": m.version,
                            "name": m.name,
                            "checksum": m.checksum,
                            "statements": list(m.statements),
                        }
                        for m in migrations
                    ]
                },
            )
            raw_info = self._bridge.call_raw("db.info")
            parsed_queries = {q.name: q for q in db_tool.parse_named_queries(QUERIES_SQL)}

            raw_create_proj = self._bridge.call_raw(
                "db.exec",
                {"sql": parsed_queries["create_project"].sql, "params": {"slug": "roc", "name": "Roc Web"}},
            )
            raw_create_task1 = self._bridge.call_raw(
                "db.exec",
                {
                    "sql": parsed_queries["create_task"].sql,
                    "params": {
                        "project_id": 1,
                        "title": "Nested JSON & Tag Union Task",
                        "notes": None,
                        "estimate_hours": 3.25,
                        "attachment": {"$type": "blob", "hex": "deadbeef"},
                        "meta_json": {"$type": "json", "value": '{"priority":"high"}'},
                        "tags_json": {"$type": "json", "value": '["roc","sqlite"]'},
                    },
                },
            )
            raw_create_task2 = self._bridge.call_raw(
                "db.exec",
                {
                    "sql": parsed_queries["create_task"].sql,
                    "params": {
                        "project_id": 1,
                        "title": "Blocked Workflow Task",
                        "notes": "waiting on disk check",
                        "estimate_hours": 1.0,
                        "attachment": None,
                        "meta_json": {"$type": "json", "value": '{"priority":"critical"}'},
                        "tags_json": {"$type": "json", "value": '["ci"]'},
                    },
                },
            )
            self.assertIn('"ok":', raw_create_task2)

            spec_in_progress = {
                "labels": ["win64", "sqlite"],
                "priority": "High",
                "reviewers": [{"handle": "bob", "team": "runtime"}],
                "state": {"InProgress": {"attempt": 2, "owner": {"handle": "alice", "team": "storage"}}},
            }
            spec_blocked = {
                "labels": ["ci"],
                "priority": "Critical",
                "reviewers": [],
                "state": {"Blocked": {"blockers": [101, 202], "reason": "disk_check"}},
            }
            spec_completed = {
                "labels": ["win64", "sqlite"],
                "priority": "High",
                "reviewers": [{"handle": "bob", "team": "runtime"}],
                "state": {"Completed": {"actor": "alice", "verified": True}},
            }

            raw_upd_spec1 = self._bridge.call_raw(
                "db.exec",
                {
                    "sql": parsed_queries["update_task_spec"].sql,
                    "params": {"id": 1, "spec": {"$type": "json", "value": json.dumps(spec_in_progress)}},
                },
            )
            raw_upd_spec2 = self._bridge.call_raw(
                "db.exec",
                {
                    "sql": parsed_queries["update_task_spec"].sql,
                    "params": {"id": 2, "spec": {"$type": "json", "value": json.dumps(spec_blocked)}},
                },
            )
            self.assertIn('"ok":', raw_upd_spec2)

            # Task 1 before any history -> last_state_json is SQL NULL
            raw_get_spec_no_hist = self._bridge.call_raw(
                "db.query_one",
                {"sql": parsed_queries["get_task_spec"].sql, "params": {"id": 1}},
            )
            # Append 2 immutable history snapshots: Queued (unit tag) then Completed (nested record tag)
            spec_queued = {
                "labels": ["triage"],
                "priority": "Low",
                "reviewers": [],
                "state": "Queued",
            }
            raw_hist_queued = self._bridge.call_raw(
                "db.exec",
                {
                    "sql": parsed_queries["append_task_history"].sql,
                    "params": {
                        "task_id": 1,
                        "event_kind": "queued",
                        "spec_snapshot": {"$type": "json", "value": json.dumps(spec_queued)},
                    },
                },
            )
            raw_get_spec_unit_tag = self._bridge.call_raw(
                "db.query_one",
                {"sql": parsed_queries["get_task_spec"].sql, "params": {"id": 1}},
            )
            raw_hist_done = self._bridge.call_raw(
                "db.exec",
                {
                    "sql": parsed_queries["append_task_history"].sql,
                    "params": {
                        "task_id": 1,
                        "event_kind": "completed",
                        "spec_snapshot": {"$type": "json", "value": json.dumps(spec_completed)},
                    },
                },
            )
            self.assertIn('"ok":', raw_hist_done)
            raw_get_spec_payload_tag = self._bridge.call_raw(
                "db.query_one",
                {"sql": parsed_queries["get_task_spec"].sql, "params": {"id": 1}},
            )
            raw_list_with_spec = self._bridge.call_raw(
                "db.query",
                {"sql": parsed_queries["list_tasks_with_spec"].sql, "params": {"project_id": 1}},
            )
            raw_list_history = self._bridge.call_raw(
                "db.query",
                {"sql": parsed_queries["list_task_history"].sql, "params": {"task_id": 1}},
            )
            raw_get_task = self._bridge.call_raw(
                "db.query_one",
                {"sql": parsed_queries["get_task_by_id"].sql, "params": {"id": 1}},
            )
            raw_summary = self._bridge.call_raw(
                "db.query_one",
                {"sql": parsed_queries["project_summary_json"].sql, "params": {"project_id": 1}},
            )

            # Generate local-import TaskQueries.roc for standalone `roc test`
            wire_dir = tdir / "wire_roc"
            wire_dir.mkdir()
            shutil.copy(PLATFORM_DB_ROC, wire_dir / "Db.roc")
            (wire_dir / "Host.roc").write_text(
                'Host :: [].{\n    perform! : Str, Str => Str\n    perform! = |_, _| "{}"\n}\n',
                encoding="utf-8",
            )
            run_cli(
                "generate",
                "--migrations",
                str(MIGRATIONS_DIR),
                "--queries",
                str(QUERIES_SQL),
                "--db-import",
                "Db",
                "--out",
                str(wire_dir / "TaskQueries.roc"),
            )

            wire_test_src = f'''import Db
import TaskQueries

WireTest :: [].{{
    ok : Str
    ok = "ok"
}}

expect {{
    res : Try(Db.OkEnvelope(Db.MigrateResult), [InvalidJson(Str)])
    res = Encoding.Json.parse("{roc_escape(raw_migrate)}")
    match res {{
        Ok(env) => env.ok.schema_version == 4 and env.ok.applied.len() == 4
        Err(_) => Bool.False
    }}
}}

expect {{
    res : Try(Db.OkEnvelope(Db.InfoResult), [InvalidJson(Str)])
    res = Encoding.Json.parse("{roc_escape(raw_info)}")
    match res {{
        Ok(env) => env.ok.schema_version == 4 and env.ok.max_stmt_ms > 0 and env.ok.max_rows > 0
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_create_project_result("{roc_escape(raw_create_proj)}") {{
        Ok(r) =>
            match r.row {{
                Found(p) => p.id == 1 and p.slug == "roc"
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_create_task_result("{roc_escape(raw_create_task1)}") {{
        Ok(r) =>
            match r.row {{
                Found(t) =>
                    t.id == 1
                        and t.notes.is_null()
                        and t.estimate_hours == Db.NullF64.Value(3.25)
                        and t.attachment == Db.NullBlob.Value({{ blob_hex: "deadbeef" }})
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_update_task_spec_result("{roc_escape(raw_upd_spec1)}") {{
        Ok(r) =>
            match r.row {{
                Found(row) =>
                    row.spec_json.priority == High
                        and row.spec_json.labels == ["win64", "sqlite"]
                        and match row.spec_json.state {{
                            InProgress(s) => s.attempt == 2 and s.owner.handle == "alice" and s.owner.team == "storage"
                            _ => Bool.False
                        }}
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_get_task_spec_result("{roc_escape(raw_get_spec_no_hist)}") {{
        Ok(r) =>
            match r.row {{
                Found(row) =>
                    match row.last_state_json {{
                        Null => Bool.True
                        Value(_) => Bool.False
                    }}
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_append_task_history_result("{roc_escape(raw_hist_queued)}") {{
        Ok(r) =>
            match r.row {{
                Found(h) => h.event_kind == "queued" and h.spec_snapshot_json.state == Queued
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_get_task_spec_result("{roc_escape(raw_get_spec_unit_tag)}") {{
        Ok(r) =>
            match r.row {{
                Found(row) =>
                    match row.last_state_json {{
                        Value(Queued) => Bool.True
                        _ => Bool.False
                    }}
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_get_task_spec_result("{roc_escape(raw_get_spec_payload_tag)}") {{
        Ok(r) =>
            match r.row {{
                Found(row) =>
                    match row.last_state_json {{
                        Value(Completed(c)) => c.actor == "alice" and c.verified == Bool.True
                        _ => Bool.False
                    }}
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_list_tasks_with_spec_result("{roc_escape(raw_list_with_spec)}") {{
        Ok(r) =>
            r.row_count == 2
                and match r.rows.last() {{
                    Ok(t2) =>
                        t2.spec_json.priority == Critical
                            and match t2.spec_json.state {{
                                Blocked(b) => b.reason == "disk_check" and b.blockers == [101, 202]
                                _ => Bool.False
                            }}
                    Err(_) => Bool.False
                }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_list_task_history_result("{roc_escape(raw_list_history)}") {{
        Ok(r) => r.row_count == 2 and r.rows.len() == 2
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_get_task_by_id_result("{roc_escape(raw_get_task)}") {{
        Ok(r) =>
            match r.row {{
                Found(t) => t.priority == Db.NullStr.Value("high") and t.tag_count == 2
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_project_summary_json_result("{roc_escape(raw_summary)}") {{
        Ok(r) =>
            match r.row {{
                Found(s) => s.id == 1 and s.slug == "roc" and s.summary_json.contains("Blocked Workflow Task")
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    stmt = TaskQueries.stmt_update_task_spec({{
        id: 1,
        spec: {{
            priority: Critical,
            state: Blocked({{ reason: "ci", blockers: [7, 8] }}),
            labels: ["release"],
            reviewers: [{{ handle: "eve", team: "qa" }}],
        }},
    }})
    match Db.encode_statement_json(stmt) {{
        Ok(s) => s.contains("Blocked") and s.contains("release") and s.contains("eve")
        Err(_) => Bool.False
    }}
}}

expect {{
    Db.check_error_envelope("{{\\"error\\":\\"authorizer_denied: out-of-band TRANSACTION (COMMIT)\\"}}")
        == Err(AuthorizerDenied("authorizer_denied: out-of-band TRANSACTION (COMMIT)"))
}}

expect {{
    Db.check_error_envelope("{{\\"error\\":\\"statement_timeout: exceeded 40 ms\\"}}")
        == Err(Timeout("statement_timeout: exceeded 40 ms"))
}}

expect {{
    Db.check_error_envelope("{{\\"error\\":\\"read_queue_full: reader wait queue full (1/1)\\"}}")
        == Err(QueueFull("read_queue_full: reader wait queue full (1/1)"))
}}

expect {{
    Db.check_error_envelope("{{\\"error\\":\\"result_rows_limit: exceeded 10 rows\\"}}")
        == Err(LimitExceeded("result_rows_limit: exceeded 10 rows"))
}}
'''
            (wire_dir / "WireTest.roc").write_text(wire_test_src, encoding="utf-8")

            for opt in ("dev", "interpreter"):
                rt = subprocess.run(
                    ["roc", "test", f"--opt={opt}", "--verbose", str(wire_dir / "WireTest.roc")],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(
                    rt.returncode,
                    0,
                    f"roc test --opt={opt} failed:\n{rt.stdout}\n{rt.stderr}",
                )
                self.assertIn("All (18) tests passed", rt.stdout)

    # ------------------------------------------------------------------
    # 6. Strict Append-Only Schema Rehearsal & Deterministic Append-Only Transforms
    # ------------------------------------------------------------------
    def test_06_schema_rehearsal_and_deterministic_append_only_transforms(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rf_e2e_transform_") as td:
            tdir = Path(td)

            # A. Seeded v1 -> v4 rehearsal with --strict-append-only proves dual-run determinism
            reh = json.loads(
                run_cli(
                    "rehearse",
                    "--migrations",
                    str(MIGRATIONS_DIR),
                    "--seed",
                    str(SEED_V1_SQL),
                    "--seed-at",
                    "1",
                    "--queries",
                    str(QUERIES_SQL),
                    "--ledger",
                    str(LEDGER_JSON),
                    "--strict-append-only",
                    "--json",
                ).stdout
            )
            self.assertTrue(reh["clean_rehearsal"]["deterministic"])
            self.assertTrue(reh["clean_rehearsal"]["all_append_only"])
            self.assertTrue(reh["seeded_rehearsal"]["deterministic"])
            self.assertEqual(reh["seeded_rehearsal"]["row_counts_after"]["task_history"], 3)

            # B. --strict-append-only rejects destructive DDL (DROP TABLE)
            bad_migs = tdir / "destructive_migs"
            shutil.copytree(MIGRATIONS_DIR, bad_migs)
            (bad_migs / "005_drop_history.sql").write_text("DROP TABLE task_history;\n", encoding="utf-8")
            bad_reh = run_cli(
                "rehearse",
                "--migrations",
                str(bad_migs),
                "--strict-append-only",
                check=False,
            )
            self.assertNotEqual(bad_reh.returncode, 0)
            self.assertIn("Strict append-only rehearsal violation", bad_reh.stderr)

            # C. Deterministic, idempotent, append-only SQL transform (dry-run + live + replay)
            db_path = tdir / "transform.sqlite"
            run_cli("migrate", "--db", str(db_path), "--migrations", str(MIGRATIONS_DIR), "--target", "1")
            os.environ["ROC_WEB_DB"] = str(db_path)
            # Load deterministic v1 seed then upgrade to v4
            conn_seed = __import__("sqlite3").connect(str(db_path))
            conn_seed.executescript(SEED_V1_SQL.read_text(encoding="utf-8"))
            conn_seed.close()
            run_cli("migrate", "--db", str(db_path), "--migrations", str(MIGRATIONS_DIR))

            dry = json.loads(
                run_cli(
                    "transform",
                    "--db",
                    str(db_path),
                    "--sql",
                    str(TRANSFORM_SQL),
                    "--dry-run",
                    "--json",
                ).stdout
            )
            self.assertFalse(dry["applied"])
            self.assertTrue(dry["rehearsal"]["idempotent"])
            self.assertTrue(dry["rehearsal"]["deterministic"])
            self.assertTrue(dry["rehearsal"]["append_only_verified"])
            self.assertEqual(dry["rehearsal"]["changes_first_pass"], 3)
            self.assertEqual(dry["rehearsal"]["changes_second_pass"], 0)
            self.assertEqual(dry["rehearsal"]["row_counts_before"]["task_history"], 3)
            self.assertEqual(dry["rehearsal"]["row_counts_after"]["task_history"], 6)

            # Live DB still has 3 history rows after dry-run
            self.assertEqual(
                self._bridge.call("db.query_one", {"sql": "SELECT COUNT(*) AS cnt FROM task_history"})["ok"]["row"]["cnt"],
                3,
            )
            self._bridge.shutdown()

            # Apply live transform
            live1 = json.loads(
                run_cli("transform", "--db", str(db_path), "--sql", str(TRANSFORM_SQL), "--json").stdout
            )
            self.assertTrue(live1["applied"])
            self.assertEqual(live1["changes"], 3)
            self.assertEqual(live1["content_sha256"], dry["rehearsal"]["after_content_sha256"])

            # Second live apply is a deterministic no-op with identical content_sha256
            live2 = json.loads(
                run_cli("transform", "--db", str(db_path), "--sql", str(TRANSFORM_SQL), "--json").stdout
            )
            self.assertEqual(live2["changes"], 0)
            self.assertEqual(live2["content_sha256"], live1["content_sha256"])

            # Non-append-only transform (UPDATE mutating existing row) rejected by rehearsal!
            mut_sql = tdir / "mutating.sql"
            mut_sql.write_text("UPDATE projects SET name = 'Mutated' WHERE slug = 'core';\n", encoding="utf-8")
            mut_res = run_cli("transform", "--db", str(db_path), "--sql", str(mut_sql), check=False)
            self.assertNotEqual(mut_res.returncode, 0)
            self.assertIn("Strict append-only transform violation", mut_res.stderr)

            # Non-idempotent append transform (duplicates rows on second run) rejected by rehearsal!
            non_idem_sql = tdir / "non_idem.sql"
            non_idem_sql.write_text(
                "INSERT INTO tasks (project_id, title, created_at) VALUES (1, 'dup', '2026-01-01T00:00:00.000Z');\n",
                encoding="utf-8",
            )
            non_idem_res = run_cli("transform", "--db", str(db_path), "--sql", str(non_idem_sql), check=False)
            self.assertNotEqual(non_idem_res.returncode, 0)
            self.assertIn("not idempotent", non_idem_res.stderr)

    # ------------------------------------------------------------------
    # 7. Native Windows x64 & Linux x64 Cross-Compilation Release Gate
    # ------------------------------------------------------------------
    def test_07_cross_compile_windows_x64_and_linux_musl(self) -> None:
        zig_bin = shutil.which("zig")
        uv_inc = REPO_ROOT / ".build" / "vendor" / "libuv" / "include"
        sq_inc = REPO_ROOT / ".build" / "vendor" / "sqlite"
        if not zig_bin or not uv_inc.is_dir() or not sq_inc.is_dir():
            self.skipTest("zig or vendored libuv/sqlite headers unavailable for cross-compile check")

        with tempfile.TemporaryDirectory(prefix="rf_xcompile_") as td:
            tdir = Path(td)
            for target in ("x86_64-windows-gnu", "x86_64-linux-musl"):
                for src in (NATIVE_C, C_TEST_SRC):
                    with self.subTest(target=target, file=src.name):
                        obj = tdir / f"{src.stem}_{target}.o"
                        res = subprocess.run(
                            [
                                zig_bin,
                                "cc",
                                "-target",
                                target,
                                "-std=c11",
                                "-Wall",
                                "-Wextra",
                                "-Werror",
                                "-Wpedantic",
                                "-Wshadow",
                                "-O2",
                                f"-I{uv_inc}",
                                f"-I{sq_inc}",
                                "-c",
                                str(src),
                                "-o",
                                str(obj),
                            ],
                            capture_output=True,
                            text=True,
                        )
                        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
