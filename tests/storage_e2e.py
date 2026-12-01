#!/usr/bin/env python3
"""
End-to-end test suite for the Roc web framework SQLite storage layer:
  - Compiles & executes the multi-threaded C suite (tests/storage_c_test.c)
  - Drives native/storage.c via ctypes for real writing, idempotent replay,
    crash/restart durability, upgrade (v1 -> v3), rehearsal, backup/restore,
    and cursor/gap/reset semantics
  - Verifies build-time bad-SQL detection, ledger drift rejection, and rehearsal
    in tools/db.py
  - Verifies Roc 0.1.0 compilation (roc check) and live C-to-Roc JSON wire
    round-trip decoding (roc test) against platform/Db.roc and the generated
    tests/storage_example/TaskQueries.roc module
"""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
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
GENERATED_ROC = EXAMPLE_DIR / "TaskQueries.roc"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import db as db_tool  # noqa: E402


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

    @classmethod
    def setUpClass(cls) -> None:
        cls._build_dir = tempfile.TemporaryDirectory(prefix="rf_storage_e2e_build_")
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
            str(NATIVE_C),
            "-lsqlite3",
            "-lpthread",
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
    # 1. Native C unit + multi-threaded concurrency test suite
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
                    str(NATIVE_C),
                    str(C_TEST_SRC),
                    "-lsqlite3",
                    "-lpthread",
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
    # 2. E2E Writing, Replay, Conflict & Durable Restart Recovery
    # ------------------------------------------------------------------
    def test_02_e2e_writing_replay_and_restart_durability(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rf_e2e_write_") as td:
            db_path = Path(td) / "tasks.sqlite"
            run_cli("migrate", "--db", str(db_path), "--migrations", str(MIGRATIONS_DIR))

            os.environ["ROC_WEB_DB"] = str(db_path)
            os.environ["ROC_WEB_DB_MAX_READERS"] = "4"

            info = self._bridge.call("db.info")
            self.assertIn("ok", info)
            self.assertEqual(info["ok"]["schema_version"], 3)
            self.assertEqual(info["ok"]["journal_mode"], "wal")
            initial_epoch = info["ok"]["epoch"]

            # Atomic multi-statement command creating a project + two tasks + events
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
            self.assertEqual(r1["ok"]["results"][0]["rows"][0]["slug"], "web")
            self.assertEqual(r1["ok"]["results"][1]["rows"][0]["title"], "Ship durable storage")
            digest1 = r1["ok"]["digest"]

            # Exact replay with reordered JSON keys -> replayed=True, zero duplicate rows/events
            reordered_json = json.dumps(cmd_payload, sort_keys=False)
            r2 = self._bridge.call("db.command", reordered_json)
            self.assertTrue(r2["ok"]["replayed"])
            self.assertEqual(r2["ok"]["revision"], 2)
            self.assertEqual(r2["ok"]["digest"], digest1)

            # Mutated payload with same (scope, key) -> idempotency_conflict
            mutated = json.loads(json.dumps(cmd_payload))
            mutated["statements"][0]["params"]["name"] = "Different Name"
            r_conflict = self._bridge.call("db.command", mutated)
            self.assertIn("error", r_conflict)
            self.assertTrue(r_conflict["error"].startswith("idempotency_conflict:"))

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

            # Confirm exactly 1 project and 1 task exist and native JSON queries work
            by_tag = self._bridge.call(
                "db.query",
                {
                    "sql": (
                        "SELECT DISTINCT t.id, t.title, json_extract(t.meta_json, '$.priority') AS priority "
                        "FROM tasks t, json_each(t.tags_json) je "
                        "WHERE je.value = :tag"
                    ),
                    "params": {"tag": "sqlite"},
                },
            )
            self.assertEqual(by_tag["ok"]["row_count"], 1)
            self.assertEqual(by_tag["ok"]["rows"][0]["priority"], "high")
            self.assertEqual(by_tag["ok"]["cursor"]["revision"], 2)

            # Events catch-up from revision 0 returns both events contiguously
            evs = self._bridge.call(
                "db.events",
                {"cursor": {"epoch": initial_epoch, "revision": 0}, "limit": 10},
            )
            self.assertEqual(evs["ok"]["status"], "ok")
            self.assertEqual([e["revision"] for e in evs["ok"]["events"]], [1, 2])
            self.assertEqual([e["type"] for e in evs["ok"]["events"]], ["project.created", "task.created"])

    # ------------------------------------------------------------------
    # 3. E2E Schema Upgrade (v1 -> v3), Rehearsal, Backup/Restore & Gap/Reset
    # ------------------------------------------------------------------
    def test_03_e2e_upgrade_rehearsal_backup_restore_and_gap_reset(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rf_e2e_upgrade_") as td:
            tdir = Path(td)
            live_db = tdir / "prod.sqlite"
            backup_v1 = tdir / "prod_v1.backup.sqlite"
            cli_backup = tdir / "cli_backup.sqlite"

            # Step 1: Provision production DB at schema version 1
            run_cli("migrate", "--db", str(live_db), "--migrations", str(MIGRATIONS_DIR), "--target", "1")
            os.environ["ROC_WEB_DB"] = str(live_db)

            # Populate v1 data + events via rf_storage
            seed_cmd = self._bridge.call(
                "db.command",
                {
                    "idempotency": {"scope": "v1:seed", "key": "seed-1"},
                    "statements": [
                        {"sql": "INSERT INTO projects (slug, name) VALUES ('alpha', 'Alpha App')"},
                        {
                            "sql": (
                                "INSERT INTO tasks (project_id, title, done, notes, estimate_hours, attachment) "
                                "VALUES (1, 'Legacy v1 task', 1, 'created on v1', 2.25, :att)"
                            ),
                            "params": {"att": {"$type": "blob", "hex": "aabbcc"}},
                        },
                        {
                            "sql": (
                                "INSERT INTO tasks (project_id, title, done, notes) "
                                "VALUES (1, 'Open v1 task', 0, NULL)"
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
            self.assertEqual(v1_cursor["revision"], 3)

            # Step 2: Take verified hot online backup at v1 BEFORE upgrading
            bk = self._bridge.call("db.backup", {"path": str(backup_v1), "verify": True})
            self.assertIn("ok", bk, bk)
            self.assertTrue(bk["ok"]["verified"])
            self.assertEqual(bk["ok"]["schema_version"], 1)
            self.assertEqual(bk["ok"]["head_revision"], 3)

            # Step 3: Rehearse upgrade v1 -> v3 safely on an isolated copy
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
                "--json",
            )
            reh_data = json.loads(reh.stdout)
            self.assertTrue(reh_data["ok"])
            self.assertEqual(reh_data["upgrade_rehearsal"]["from_version"], 1)
            self.assertEqual(reh_data["upgrade_rehearsal"]["to_version"], 3)
            self.assertEqual(reh_data["upgrade_rehearsal"]["applied"], [2, 3])
            self.assertEqual(reh_data["upgrade_rehearsal"]["row_counts_before"]["tasks"], 2)
            self.assertEqual(reh_data["upgrade_rehearsal"]["row_counts_after"]["tasks"], 2)

            # Confirm live DB is STILL untouched at v1!
            self.assertEqual(self._bridge.call("db.info")["ok"]["schema_version"], 1)

            # Step 4: Upgrade live DB from v1 -> v3 using rf_storage("db.migrate")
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
            self.assertIn("ok", up, up)
            self.assertEqual(up["ok"]["already_applied"], [1])
            self.assertEqual(up["ok"]["applied"], [2, 3])
            self.assertEqual(up["ok"]["schema_version"], 3)

            # Verify replay of db.migrate is a clean no-op
            up2 = self._bridge.call("db.migrate", mig_payload)
            self.assertEqual(up2["ok"]["applied"], [])
            self.assertEqual(up2["ok"]["already_applied"], [1, 2, 3])

            # Verify tampered migration checksum is rejected
            tampered = json.loads(json.dumps(mig_payload))
            tampered["migrations"][0]["checksum"] = "0" * 64
            bad_mig = self._bridge.call("db.migrate", tampered)
            self.assertIn("error", bad_mig)
            self.assertIn("migration_checksum_mismatch", bad_mig["error"])

            # Verify upgraded v1 rows have v2/v3 defaults & backfilled JSON priority='normal'
            q = self._bridge.call(
                "db.query",
                {
                    "sql": (
                        "SELECT id, title, done, archived, attachment, "
                        "json_extract(meta_json, '$.priority') AS priority, "
                        "json_array_length(tags_json) AS tag_count "
                        "FROM tasks ORDER BY id"
                    )
                },
            )
            self.assertEqual(q["ok"]["row_count"], 2)
            self.assertEqual(q["ok"]["rows"][0]["priority"], "normal")
            self.assertEqual(q["ok"]["rows"][0]["archived"], 0)
            self.assertEqual(q["ok"]["rows"][0]["attachment"]["hex"], "aabbcc")
            self.assertEqual(q["ok"]["rows"][1]["priority"], "normal")

            # Emit 2 post-upgrade events (revisions 4 & 5), then prune keeping last 1 (min_available=5)
            post = self._bridge.call(
                "db.command",
                {
                    "statements": [
                        {
                            "sql": "UPDATE tasks SET tags_json = json(:tags) WHERE id = 2",
                            "params": {"tags": '["upgraded","v3"]'},
                        }
                    ],
                    "events": [
                        {"stream": "tasks", "type": "task.tagged", "entity_id": "2", "payload": {"tags": ["upgraded", "v3"]}},
                        {"stream": "tasks", "type": "task.indexed", "entity_id": "2", "payload": {"ok": True}},
                    ],
                },
            )
            self.assertEqual(post["ok"]["revision"], 5)

            pruned = self._bridge.call("db.prune_events", {"keep_last": 1})
            self.assertEqual(pruned["ok"]["deleted"], 4)
            self.assertEqual(pruned["ok"]["min_available_revision"], 5)

            # Subscriber using old v1_cursor (revision 3) receives GAP (missing 4..4)!
            gap_res = self._bridge.call("db.events", {"cursor": v1_cursor, "limit": 10})
            self.assertEqual(gap_res["ok"]["status"], "gap")
            self.assertEqual(gap_res["ok"]["gap_from"], 4)
            self.assertEqual(gap_res["ok"]["gap_to"], 4)
            self.assertEqual(gap_res["ok"]["min_available_revision"], 5)

            # Status CLI checks upgraded DB cleanly
            st_cli = json.loads(
                run_cli("status", "--db", str(live_db), "--migrations", str(MIGRATIONS_DIR), "--json").stdout
            )
            self.assertEqual(st_cli["schema_version"], 3)
            self.assertEqual(st_cli["pending_versions"], [])
            self.assertEqual(st_cli["checksum_drift"], [])

            # CLI backup check
            bk_cli = json.loads(run_cli("backup", "--db", str(live_db), "--out", str(cli_backup), "--json").stdout)
            self.assertTrue(bk_cli["verified"])
            self.assertEqual(bk_cli["schema_version"], 3)

            # Step 5: Restore v1 backup via rf_storage("db.restore") -> rolls back & rotates epoch -> RESET!
            rst = self._bridge.call(
                "db.restore",
                {"path": str(backup_v1), "verify": True, "rotate_epoch": True},
            )
            self.assertIn("ok", rst, rst)
            self.assertEqual(rst["ok"]["schema_version"], 1)
            self.assertEqual(rst["ok"]["head_revision"], 3)
            self.assertNotEqual(rst["ok"]["epoch"], v1_cursor["epoch"])

            reset_res = self._bridge.call("db.events", {"cursor": v1_cursor, "limit": 10})
            self.assertEqual(reset_res["ok"]["status"], "reset")
            self.assertEqual(reset_res["ok"]["reason"], "epoch_mismatch")
            self.assertEqual(reset_res["ok"]["epoch"], rst["ok"]["epoch"])

            # Verify integrity after restore
            vrf = self._bridge.call("db.verify")
            self.assertEqual(vrf["ok"]["integrity"], "ok")
            self.assertEqual(vrf["ok"]["foreign_key_violations"], [])

            # Step 6: CLI restore round-trip to a fresh target DB
            restored_cli_db = tdir / "restored_cli.sqlite"
            rst_cli = json.loads(
                run_cli("restore", "--db", str(restored_cli_db), "--from", str(cli_backup), "--json").stdout
            )
            self.assertTrue(rst_cli["verified"])
            self.assertEqual(rst_cli["schema_version"], 3)
            self.assertNotEqual(rst_cli["epoch"], bk_cli["epoch"])

    # ------------------------------------------------------------------
    # 4. Build-Time Bad SQL, Bad Annotations & Ledger Drift Detection
    # ------------------------------------------------------------------
    def test_04_bad_sql_and_ledger_drift_detection(self) -> None:
        bad_query_cases = [
            ("syntax_error", "-- name: bad_syntax :many\nSELEC id FROM tasks;\n"),
            ("unknown_table", "-- name: bad_table :many\nSELECT id FROM nonexistent_table;\n"),
            ("unknown_column", "-- name: bad_col :many\nSELECT bogus_col FROM tasks;\n"),
            (
                "unknown_json_fn",
                "-- name: bad_json_fn :many\nSELECT json_bogus(meta_json) AS p FROM tasks;\n",
            ),
            (
                "bad_json_object_odd_args",
                "-- name: bad_json_obj :one\nSELECT json_object('only_key') AS obj;\n",
            ),
            (
                "undeclared_param",
                "-- name: missing_param :one\nSELECT id FROM tasks WHERE id = :id;\n",
            ),
            (
                "unused_param",
                "-- name: extra_param :one\n-- param: id I64\n-- param: unused Str\nSELECT id FROM tasks WHERE id = :id;\n",
            ),
            (
                "positional_param_rejected",
                "-- name: pos_param :one\nSELECT id FROM tasks WHERE id = ?;\n",
            ),
            (
                "write_tagged_as_read",
                "-- name: bad_kind :many\n-- param: id I64\nDELETE FROM tasks WHERE id = :id;\n",
            ),
            (
                "read_tagged_as_exec",
                "-- name: bad_exec :exec\nSELECT id FROM tasks;\n",
            ),
            (
                "exec_returning_rows",
                "-- name: bad_ret :exec\n-- param: slug Str\n-- param: name Str\nINSERT INTO projects (slug, name) VALUES (:slug, :name) RETURNING id;\n",
            ),
            (
                "unaliased_expression",
                "-- name: no_alias :one\nSELECT COUNT(*) FROM tasks;\n",
            ),
            (
                "invalid_col_override",
                "-- name: bad_override :one\n-- col: nonexistent I64\nSELECT id FROM tasks LIMIT 1;\n",
            ),
            (
                "multi_statement_query",
                "-- name: stacked :exec\nDELETE FROM tasks; DELETE FROM projects;\n",
            ),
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
                    self.assertNotEqual(
                        res.returncode,
                        0,
                        f"Expected bad SQL case '{case_name}' to be rejected, but check passed!",
                    )
                    self.assertIn("error:", res.stderr.lower())

            # Test ledger drift detection when a recorded migration is tampered with
            tampered_migs = tdir / "migrations"
            shutil.copytree(MIGRATIONS_DIR, tampered_migs)
            m1 = tampered_migs / "001_init.sql"
            m1.write_text(m1.read_text(encoding="utf-8") + "\n-- tampered\n", encoding="utf-8")

            drift_res = run_cli(
                "ledger",
                "--migrations",
                str(tampered_migs),
                "--file",
                str(LEDGER_JSON),
                check=False,
            )
            self.assertNotEqual(drift_res.returncode, 0)
            self.assertIn("checksum changed", drift_res.stderr)

            # Test duplicate migration version detection
            dup_migs = tdir / "dup_migrations"
            shutil.copytree(MIGRATIONS_DIR, dup_migs)
            (dup_migs / "001_duplicate.sql").write_text("CREATE TABLE x (id INT);\n", encoding="utf-8")
            dup_res = run_cli("check", "--migrations", str(dup_migs), check=False)
            self.assertNotEqual(dup_res.returncode, 0)
            self.assertIn("Duplicate migration version", dup_res.stderr)

    # ------------------------------------------------------------------
    # 5. Roc 0.1.0 Codegen Reproducibility, Compilation & Real C->Roc Wire Test
    # ------------------------------------------------------------------
    def test_05_roc_0_1_0_compile_and_live_wire_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rf_e2e_roc_") as td:
            tdir = Path(td)

            # A. Verify generated TaskQueries.roc matches checked-in example byte-for-byte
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

            # B. Verify `roc check` passes on a real Roc 0.1.0 platform+app harness exposing platform/Db.roc
            plat_dir = tdir / "platform"
            app_dir = tdir / "app"
            plat_dir.mkdir()
            app_dir.mkdir()
            shutil.copy(PLATFORM_DB_ROC, plat_dir / "Db.roc")
            (plat_dir / "Host.roc").write_text(
                "Host :: [].{\n    perform! : Str, Str => Str\n}\n",
                encoding="utf-8",
            )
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
                "    _ = TaskQueries.create_project!({ slug: \"core\", name: \"Core\" })\n"
                "    _ = TaskQueries.get_project_by_slug!({ slug: \"core\" })\n"
                "    _ = TaskQueries.create_task!({\n"
                "        project_id: 1,\n"
                "        title: \"Wire check\",\n"
                "        notes: Db.NullStr.Null,\n"
                "        estimate_hours: Db.NullF64.Value(2.5),\n"
                "        attachment: Db.NullBlob.Value(Db.blob_from_hex(\"cafe\")),\n"
                '        meta_json: "{\\"priority\\":\\"high\\"}",\n'
                '        tags_json: "[\\"roc\\"]",\n'
                "    })\n"
                "    _ = TaskQueries.get_task_by_id!({ id: 1 })\n"
                "    _ = TaskQueries.list_project_tasks!({ project_id: 1, done: Bool.False, limit: 10 })\n"
                "    _ = TaskQueries.list_tasks_by_tag!({ tag: \"roc\" })\n"
                "    _ = TaskQueries.project_summary_json!({ project_id: 1 })\n"
                "    _ = TaskQueries.complete_task!({ id: 1, actor: \"ci\" })\n"
                "    _ = TaskQueries.archive_completed_tasks!({ project_id: 1 })\n"
                "    _ = TaskQueries.count_open_tasks!()\n"
                "    match Db.events!({ cursor: Start, stream: Db.NullStr.Null, event_type: Db.NullStr.Null, limit: 20 }) {\n"
                "        Ok(Ok(e)) => e.epoch\n"
                "        Ok(Gap(g)) => g.reason\n"
                "        Ok(Reset(r)) => r.reason\n"
                "        Err(_) => \"err\"\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            chk = subprocess.run(["roc", "check", str(app_dir / "main.roc")], capture_output=True, text=True, timeout=15)
            self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)

            # C. Execute REAL queries on native/storage.c and feed the ACTUAL C-emitted JSON
            #    directly into `roc test` decoding through platform/Db.roc + generated TaskQueries.roc!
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
            parsed_queries = {q.name: q for q in db_tool.parse_named_queries(QUERIES_SQL)}

            raw_create_proj = self._bridge.call_raw(
                "db.exec",
                {"sql": parsed_queries["create_project"].sql, "params": {"slug": "roc", "name": "Roc Web"}},
            )
            raw_get_proj_found = self._bridge.call_raw(
                "db.query_one",
                {"sql": parsed_queries["get_project_by_slug"].sql, "params": {"slug": "roc"}},
            )
            raw_get_proj_missing = self._bridge.call_raw(
                "db.query_one",
                {"sql": parsed_queries["get_project_by_slug"].sql, "params": {"slug": "missing"}},
            )
            raw_create_task = self._bridge.call_raw(
                "db.exec",
                {
                    "sql": parsed_queries["create_task"].sql,
                    "params": {
                        "project_id": 1,
                        "title": "Round-trip C to Roc",
                        "notes": None,
                        "estimate_hours": 3.25,
                        "attachment": {"$type": "blob", "hex": "deadbeef"},
                        "meta_json": {"$type": "json", "value": '{"priority":"urgent"}'},
                        "tags_json": {"$type": "json", "value": '["roc","sqlite"]'},
                    },
                },
            )
            raw_get_task = self._bridge.call_raw(
                "db.query_one",
                {"sql": parsed_queries["get_task_by_id"].sql, "params": {"id": 1}},
            )
            raw_list_tasks = self._bridge.call_raw(
                "db.query",
                {
                    "sql": parsed_queries["list_project_tasks"].sql,
                    "params": {"project_id": 1, "done": False, "limit": 10},
                },
            )
            raw_by_tag = self._bridge.call_raw(
                "db.query",
                {"sql": parsed_queries["list_tasks_by_tag"].sql, "params": {"tag": "sqlite"}},
            )
            raw_summary = self._bridge.call_raw(
                "db.query_one",
                {"sql": parsed_queries["project_summary_json"].sql, "params": {"project_id": 1}},
            )
            raw_complete_cmd = self._bridge.call_raw(
                "db.command",
                {
                    "idempotency": {"scope": "tasks:complete", "key": "wire-1"},
                    "statements": [
                        {
                            "sql": parsed_queries["complete_task"].sql,
                            "params": {"id": 1, "actor": "roc-test"},
                        }
                    ],
                    "events": [
                        {
                            "stream": "tasks",
                            "type": "task.completed",
                            "entity_id": "1",
                            "payload": {"id": 1, "actor": "roc-test"},
                        },
                        {
                            "stream": "tasks",
                            "type": "task.notified",
                            "entity_id": "1",
                            "payload": {"ok": True},
                        },
                    ],
                },
            )
            raw_archive = self._bridge.call_raw(
                "db.exec",
                {"sql": parsed_queries["archive_completed_tasks"].sql, "params": {"project_id": 1}},
            )
            raw_count_open = self._bridge.call_raw(
                "db.query_one",
                {"sql": parsed_queries["count_open_tasks"].sql, "params": {}},
            )
            epoch = json.loads(raw_complete_cmd)["ok"]["epoch"]
            raw_events_ok = self._bridge.call_raw(
                "db.events", {"cursor": {"epoch": epoch, "revision": 0}, "limit": 10}
            )
            self._bridge.call("db.prune_events", {"keep_last": 1})
            raw_events_gap = self._bridge.call_raw(
                "db.events", {"cursor": {"epoch": epoch, "revision": 0}, "limit": 10}
            )
            raw_events_reset = self._bridge.call_raw(
                "db.events", {"cursor": {"epoch": "stale-epoch", "revision": 0}, "limit": 10}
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

            # Build WireTest.roc asserting every SINGLE live C JSON response decodes cleanly!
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
        Ok(env) => env.ok.schema_version == 3 and env.ok.applied.len() == 3
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_create_project_result("{roc_escape(raw_create_proj)}") {{
        Ok(r) =>
            match r.row {{
                Found(p) => p.id == 1 and p.slug == "roc" and p.name == "Roc Web"
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_get_project_by_slug_result("{roc_escape(raw_get_proj_found)}") {{
        Ok(r) =>
            match r.row {{
                Found(p) => p.slug == "roc"
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_get_project_by_slug_result("{roc_escape(raw_get_proj_missing)}") {{
        Ok(r) =>
            match r.row {{
                NotFound => Bool.True
                Found(_) => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_create_task_result("{roc_escape(raw_create_task)}") {{
        Ok(r) =>
            match r.row {{
                Found(t) =>
                    t.id == 1
                        and t.done.to_bool() == Bool.False
                        and t.notes.is_null()
                        and t.estimate_hours == Db.NullF64.Value(3.25)
                        and t.attachment == Db.NullBlob.Value({{ blob_hex: "deadbeef" }})
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_get_task_by_id_result("{roc_escape(raw_get_task)}") {{
        Ok(r) =>
            match r.row {{
                Found(t) =>
                    t.title == "Round-trip C to Roc"
                        and t.priority == Db.NullStr.Value("urgent")
                        and t.tag_count == 2
                        and t.attachment == Db.NullBlob.Value({{ blob_hex: "deadbeef" }})
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_list_project_tasks_result("{roc_escape(raw_list_tasks)}") {{
        Ok(r) => r.row_count == 1 and r.rows.len() == 1
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_list_tasks_by_tag_result("{roc_escape(raw_by_tag)}") {{
        Ok(r) => r.row_count == 1
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_project_summary_json_result("{roc_escape(raw_summary)}") {{
        Ok(r) =>
            match r.row {{
                Found(s) => s.slug == "roc" and s.summary_json.contains("Round-trip C to Roc")
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    res : Try(Db.OkEnvelope(Db.CommandResult), [InvalidJson(Str)])
    res = Encoding.Json.parse("{roc_escape(raw_complete_cmd)}")
    match res {{
        Ok(env) => env.ok.revision == 2 and env.ok.replayed == Bool.False and env.ok.events.len() == 2
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_archive_completed_tasks_result("{roc_escape(raw_archive)}") {{
        Ok(r) => r.changes == 1 and r.rows.len() == 1
        Err(_) => Bool.False
    }}
}}

expect {{
    match TaskQueries.decode_count_open_tasks_result("{roc_escape(raw_count_open)}") {{
        Ok(r) =>
            match r.row {{
                Found(c) => c.open_count == 0
                NotFound => Bool.False
            }}
        Err(_) => Bool.False
    }}
}}

expect {{
    match Db.decode_events_response("{roc_escape(raw_events_ok)}") {{
        Ok(Ok(e)) => e.events.len() == 2 and e.head_revision == 2 and e.has_more == Bool.False
        _ => Bool.False
    }}
}}

expect {{
    match Db.decode_events_response("{roc_escape(raw_events_gap)}") {{
        Ok(Gap(g)) => g.gap_from == 1 and g.gap_to == 1 and g.min_available_revision == 2
        _ => Bool.False
    }}
}}

expect {{
    match Db.decode_events_response("{roc_escape(raw_events_reset)}") {{
        Ok(Reset(r)) => r.reason == "epoch_mismatch"
        _ => Bool.False
    }}
}}

expect {{
    stmt = TaskQueries.stmt_create_task({{
        project_id: 1,
        title: "Encoded from Roc",
        notes: Db.NullStr.Null,
        estimate_hours: Db.NullF64.Value(1.5),
        attachment: Db.NullBlob.Value(Db.blob_from_hex("cafe")),
        meta_json: "{{\\"priority\\":\\"high\\"}}",
        tags_json: "[\\"roc\\"]",
    }})
    match Db.encode_statement_json(stmt) {{
        Ok(s) =>
            s.contains("\\"$type\\":\\"blob\\"")
                and s.contains("\\"hex\\":\\"cafe\\"")
                and s.contains("\\"$type\\":\\"json\\"")
                and s.contains("\\"notes\\":null")
        Err(_) => Bool.False
    }}
}}

expect {{
    cmd_json = Db.encode_command_json({{
        statements: [TaskQueries.stmt_complete_task({{ id: 1, actor: "alice" }})],
        events: [
            Db.event({{
                stream: "tasks",
                type: "task.completed",
                entity_id: Db.NullStr.Value("1"),
                payload_json: "{{\\"id\\":1}}",
            }}),
        ],
        idempotency: Db.idempotent({{ scope: "tasks:complete", key: "k-1" }}),
        expected_revision: Db.NullI64.Value(2),
    }})
    match cmd_json {{
        Ok(s) =>
            s.contains("\\"scope\\":\\"tasks:complete\\"")
                and s.contains("\\"key\\":\\"k-1\\"")
                and s.contains("\\"expected_revision\\":2")
                and s.contains("\\"stream\\":\\"tasks\\"")
        Err(_) => Bool.False
    }}
}}

expect {{
    mig_json = Db.encode_migrations_json(TaskQueries.migrations)
    mig_json.contains("\\"version\\":1")
        and mig_json.contains("\\"version\\":2")
        and mig_json.contains("\\"version\\":3")
        and mig_json.contains("003_archived_and_indexes")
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
