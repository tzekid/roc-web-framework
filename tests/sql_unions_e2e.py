#!/usr/bin/env python3
"""
End-to-end verification suite for discriminator-backed multi-column SQL table
tag unions, :one_exec cardinality detection (0 / 1 / >1 rows + rollback),
:many(N) / :many_exec(N) row caps, JSON column union preservation, and additive
v1 -> v2 reopening on real compiled Roc 0.1.0 web apps + actual SQLite.
"""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlencode

REPO_ROOT = Path(__file__).resolve().parent.parent
DB_TOOL = REPO_ROOT / "tools" / "db.py"
WEB_CLI = REPO_ROOT / "web"
PLATFORM_MAIN = REPO_ROOT / "platform" / "main.roc"
PLATFORM_DB_ROC = REPO_ROOT / "platform" / "Db.roc"
FIXTURE_ROOT = REPO_ROOT / "tests" / "sql_unions_example"
V1_DIR = FIXTURE_ROOT / "v1"
V2_DIR = FIXTURE_ROOT / "v2"

sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))
from http_app import listener, stop  # noqa: E402
from tools.project import dependency_path  # noqa: E402


def run_db_cli(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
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


def http_json(
    port: int, method: str, path: str, query: dict[str, object] | None = None
) -> tuple[int, dict]:
    target = path
    if query:
        target = f"{path}?{urlencode(query)}"
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(method, target)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AssertionError(
                f"{method} {target} returned non-JSON ({resp.status}): {raw!r}"
            ) from exc
        return resp.status, data
    finally:
        conn.close()


def stage_and_build_fixture(src_dir: Path, stage_dir: Path, out_bin: Path) -> Path:
    shutil.copytree(src_dir, stage_dir)
    stage_dir = stage_dir.resolve()
    main_roc = stage_dir / "main.roc"
    rel_platform = dependency_path(PLATFORM_MAIN.resolve(), stage_dir)
    text = main_roc.read_text(encoding="utf-8")
    updated = text.replace("../../../../platform/main.roc", rel_platform)
    assert updated != text, f"Expected platform import placeholder in {main_roc}"
    main_roc.write_text(updated, encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(WEB_CLI), "build", str(main_roc), "-o", str(out_bin), *(["--system-libs"] if os.getenv("ROC_WEB_TEST_SYSTEM_LIBS")=="1" else [])],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=240,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"./web build {main_roc} failed (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    assert out_bin.is_file(), f"Missing built binary: {out_bin}"
    return out_bin


class SqlUnionsE2ETests(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. Build-time union schema/query/cap validation guards
    # ------------------------------------------------------------------
    def test_01_build_time_guards_for_unions_and_caps(self) -> None:
        v1_migs = V1_DIR / "db" / "migrations"
        v2_migs = V2_DIR / "db" / "migrations"

        # Sanity: both fixtures pass check --json cleanly with unions & caps recorded
        chk_v2 = json.loads(
            run_db_cli(
                "check",
                "--migrations",
                str(v2_migs),
                "--queries",
                str(V2_DIR / "db" / "queries.sql"),
                "--json",
            ).stdout
        )
        self.assertTrue(chk_v2["ok"])
        self.assertEqual(len(chk_v2["unions"]), 1)
        self.assertEqual(chk_v2["unions"][0]["name"], "DeliveryTarget")
        q_by_name = {q["name"]: q for q in chk_v2["queries"]}
        self.assertEqual(q_by_name["list_account_notifications"]["max_rows"], 3)
        self.assertEqual(q_by_name["update_account_notifications_capped"]["max_rows"], 2)
        self.assertEqual(q_by_name["get_target_only"]["row_union"], ["Union", "DeliveryTarget"])

        base_union = (
            "-- union: DeliveryTarget on notifications by kind\n"
            '--   | Noop = "noop"\n'
            '--   | Email = "email" { to: email_to Str, subject: email_subject NullStr }\n'
            '--   | Webhook = "webhook" { url: webhook_url Str, retries: webhook_retries I64 }\n'
        )

        bad_cases: list[tuple[str, Path, str, str]] = [
            (
                "unknown_union_in_col",
                v1_migs,
                "-- name: q :one\n-- col: target Union(NoSuchUnion)\nSELECT id FROM notifications LIMIT 1;\n",
                "undeclared table union 'NoSuchUnion'",
            ),
            (
                "unknown_union_in_param",
                v1_migs,
                "-- name: q :exec\n-- param: target Union(NoSuchUnion)\nDELETE FROM notifications WHERE id = 1;\n",
                "undeclared table union 'NoSuchUnion'",
            ),
            (
                "unknown_table_in_union",
                v1_migs,
                "-- union: Bad on ghost_table by kind\n--   | A = \"a\"\n",
                "unknown table 'ghost_table'",
            ),
            (
                "unknown_disc_column_on_table",
                v1_migs,
                "-- union: Bad on notifications by bogus_kind\n--   | A = \"a\"\n",
                "discriminator column 'bogus_kind' does not exist",
            ),
            (
                "non_text_disc_column_on_table",
                v1_migs,
                "-- union: Bad on notifications by account_id\n--   | A = \"a\"\n",
                "incompatible with SQLite column type",
            ),
            (
                "unknown_variant_column_on_table",
                v1_migs,
                "-- union: Bad on notifications by kind\n--   | A = \"a\" { x: ghost_col Str }\n",
                "unknown column 'ghost_col'",
            ),
            (
                "sqlite_affinity_mismatch_in_union",
                v1_migs,
                "-- union: Bad on notifications by kind\n--   | A = \"a\" { retries: email_to I64 }\n",
                "incompatible with SQLite column type 'TEXT'",
            ),
            (
                "notnull_variant_only_column_rejected",
                v1_migs,
                "-- union: Bad on notifications by kind\n--   | A = \"a\"\n--   | B = \"b\" { created: created_at Str }\n",
                "is NOT NULL, but variant(s) A do not use it",
            ),
            (
                "duplicate_variant_tag",
                v1_migs,
                "-- union: Bad on notifications by kind\n--   | A = \"a\"\n--   | A = \"b\"\n",
                "duplicate variant tag 'A'",
            ),
            (
                "duplicate_discriminator_value",
                v1_migs,
                "-- union: Bad on notifications by kind\n--   | A = \"same\"\n--   | B = \"same\"\n",
                "duplicate discriminator value 'same'",
            ),
            (
                "incompatible_shared_column_types",
                v1_migs,
                "-- union: Bad by kind\n--   | A = \"a\" { x: shared Str }\n--   | B = \"b\" { x: shared I64 }\n",
                "incompatible types across variants",
            ),
            (
                "field_maps_to_discriminator",
                v1_migs,
                "-- union: Bad on notifications by kind\n--   | A = \"a\" { k: kind Str }\n",
                "cannot map to discriminator column 'kind'",
            ),
            (
                "empty_variant_braces",
                v1_migs,
                "-- union: Bad on notifications by kind\n--   | A = \"a\" {}\n",
                "empty '{}' in union variant",
            ),
            (
                "union_without_variants",
                v1_migs,
                "-- union: Bad on notifications by kind\n-- name: q :one\nSELECT id FROM notifications LIMIT 1;\n",
                "must declare at least one",
            ),
            (
                "stray_variant_without_union",
                v1_migs,
                "--   | Orphan = \"orphan\"\n",
                "without preceding '-- union:'",
            ),
            (
                "missing_variant_column_in_select",
                v1_migs,
                base_union
                + "-- name: q :one\n-- param: id I64\n-- col: target Union(DeliveryTarget)\n"
                + "SELECT id, kind, email_to, email_subject, webhook_url FROM notifications WHERE id = :id;\n",
                "requires result column(s) webhook_retries",
            ),
            (
                "missing_variant_column_placeholder_in_update",
                v1_migs,
                base_union
                + "-- name: q :exec\n-- param: id I64\n-- param: target Union(DeliveryTarget)\n"
                + "UPDATE notifications SET kind = :kind, email_to = :email_to, email_subject = :email_subject, webhook_url = :webhook_url WHERE id = :id;\n",
                "missing :webhook_retries",
            ),
            (
                "row_union_extra_unmapped_column",
                v1_migs,
                base_union
                + "-- name: q :one\n-- param: id I64\n-- row: Union(DeliveryTarget)\n"
                + "SELECT id, kind, email_to, email_subject, webhook_url, webhook_retries FROM notifications WHERE id = :id;\n",
                "unmapped extra column(s) ['id']",
            ),
            (
                "row_union_combined_with_col",
                v1_migs,
                base_union
                + "-- name: q :one\n-- param: id I64\n-- row: Union(DeliveryTarget)\n-- col: email_to Str\n"
                + "SELECT kind, email_to, email_subject, webhook_url, webhook_retries FROM notifications WHERE id = :id;\n",
                "cannot be combined with '-- col:'",
            ),
            (
                "v2_union_missing_new_sms_cols_in_select",
                v2_migs,
                base_union
                + '--   | Sms = "sms" { phone: sms_phone Str, urgent: sms_urgent Bool }\n'
                + "-- name: q :one\n-- param: id I64\n-- col: target Union(DeliveryTarget)\n"
                + "SELECT id, kind, email_to, email_subject, webhook_url, webhook_retries FROM notifications WHERE id = :id;\n",
                "sms_phone, sms_urgent",
            ),
            (
                "cap_zero_rejected",
                v1_migs,
                "-- name: q :many(0)\nSELECT id FROM notifications;\n",
                "out of range",
            ),
            (
                "cap_negative_rejected",
                v1_migs,
                "-- name: q :many(-3)\nSELECT id FROM notifications;\n",
                "invalid row cap",
            ),
            (
                "cap_non_numeric_rejected",
                v1_migs,
                "-- name: q :many(ten)\nSELECT id FROM notifications;\n",
                "invalid row cap",
            ),
            (
                "cap_on_one_rejected",
                v1_migs,
                "-- name: q :one(1)\nSELECT id FROM notifications LIMIT 1;\n",
                "only supported on ':many(N)' and ':many_exec(N)'",
            ),
            (
                "cap_on_one_exec_rejected",
                v1_migs,
                "-- name: q :one_exec(1)\n-- param: id I64\nDELETE FROM notifications WHERE id = :id RETURNING id;\n",
                "only supported on ':many(N)' and ':many_exec(N)'",
            ),
            (
                "cap_on_exec_rejected",
                v1_migs,
                "-- name: q :exec(5)\nDELETE FROM notifications;\n",
                "only supported on ':many(N)' and ':many_exec(N)'",
            ),
        ]

        with tempfile.TemporaryDirectory(prefix="rf_union_guards_") as td:
            tdir = Path(td)
            for name, migs_dir, sql_text, expected_err in bad_cases:
                with self.subTest(case=name):
                    qpath = tdir / f"{name}.sql"
                    qpath.write_text(sql_text, encoding="utf-8")
                    res = run_db_cli(
                        "check",
                        "--migrations",
                        str(migs_dir),
                        "--queries",
                        str(qpath),
                        check=False,
                    )
                    self.assertNotEqual(res.returncode, 0, f"Expected '{name}' to fail check")
                    self.assertIn(
                        expected_err,
                        res.stderr,
                        f"Case '{name}' stderr did not contain {expected_err!r}:\n{res.stderr}",
                    )

    # ------------------------------------------------------------------
    # 2. Pure Roc 0.1.0 decoder/encoder & cardinality tests (dev + interpreter)
    # ------------------------------------------------------------------
    def test_02_pure_roc_union_decoder_encoder_and_cardinality_tests(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rf_union_roc_test_") as td:
            tdir = Path(td)
            shutil.copy(PLATFORM_DB_ROC, tdir / "Db.roc")
            (tdir / "Host.roc").write_text(
                'Host :: [].{\n    perform! : Str, Str => Str\n    perform! = |_, _| "{}"\n}\n',
                encoding="utf-8",
            )
            run_db_cli(
                "generate",
                "--migrations",
                str(V2_DIR / "db" / "migrations"),
                "--queries",
                str(V2_DIR / "db" / "queries.sql"),
                "--db-import",
                "Db",
                "--out",
                str(tdir / "Queries.roc"),
            )

            roc_test_src = r'''import Db
import Queries

UnionUnitTest :: [].{
    ok : Str
    ok = "ok"
}

# Safe encoding: every inactive variant column is bound to Db.Param.Null
expect {
    p = Queries.encode_delivery_target_params(Sms({ phone: "+15550100", urgent: Bool.True }))
    p.kind == Db.Param.Text("sms")
        and p.sms_phone == Db.Param.Text("+15550100")
        and p.sms_urgent == Db.Param.Bool(Bool.True)
        and p.email_to == Db.Param.Null
        and p.email_subject == Db.Param.Null
        and p.webhook_url == Db.Param.Null
        and p.webhook_retries == Db.Param.Null
        and p.webhook_active == Db.Param.Null
        and p.webhook_meta_json == Db.Param.Null
}

expect {
    p = Queries.encode_delivery_target_params(Noop)
    p.kind == Db.Param.Text("noop")
        and p.email_to == Db.Param.Null
        and p.webhook_url == Db.Param.Null
        and p.sms_phone == Db.Param.Null
        and p.sms_urgent == Db.Param.Null
}

# Guard unknown discriminator tag
expect {
    w : Queries.DeliveryTargetWire
    w = {
        kind: Db.NullStr.Value("pigeon"),
        email_to: Db.NullStr.Null,
        email_subject: Db.NullStr.Null,
        webhook_url: Db.NullStr.Null,
        webhook_retries: Db.NullI64.Null,
        webhook_active: Db.NullBool.Null,
        webhook_meta_json: Db.NullStr.Null,
        sms_phone: Db.NullStr.Null,
        sms_urgent: Db.NullBool.Null,
    }
    match Queries.decode_delivery_target_wire(w) {
        Err(DecodeError(msg)) => msg.contains("unknown tag 'pigeon'") and msg.contains("kind")
        _ => Bool.False
    }
}

# Guard unexpected foreign column on active variant
expect {
    w : Queries.DeliveryTargetWire
    w = {
        kind: Db.NullStr.Value("email"),
        email_to: Db.NullStr.Value("a@b.com"),
        email_subject: Db.NullStr.Null,
        webhook_url: Db.NullStr.Value("https://stray.example"),
        webhook_retries: Db.NullI64.Null,
        webhook_active: Db.NullBool.Null,
        webhook_meta_json: Db.NullStr.Null,
        sms_phone: Db.NullStr.Null,
        sms_urgent: Db.NullBool.Null,
    }
    match Queries.decode_delivery_target_wire(w) {
        Err(DecodeError(msg)) => msg.contains("unexpected non-NULL") and msg.contains("webhook_url")
        _ => Bool.False
    }
}

# Guard NULL discriminator with non-NULL payload column in NullUnion
expect {
    w : Queries.DeliveryTargetWire
    w = {
        kind: Db.NullStr.Null,
        email_to: Db.NullStr.Null,
        email_subject: Db.NullStr.Null,
        webhook_url: Db.NullStr.Null,
        webhook_retries: Db.NullI64.Null,
        webhook_active: Db.NullBool.Null,
        webhook_meta_json: Db.NullStr.Null,
        sms_phone: Db.NullStr.Value("+1555"),
        sms_urgent: Db.NullBool.Null,
    }
    match Queries.decode_delivery_target_opt_wire(w) {
        Err(DecodeError(msg)) => msg.contains("NULL discriminator") and msg.contains("sms_phone")
        _ => Bool.False
    }
}

# Valid NullUnion when discriminator and all payload columns are NULL
expect {
    w : Queries.DeliveryTargetWire
    w = {
        kind: Db.NullStr.Null,
        email_to: Db.NullStr.Null,
        email_subject: Db.NullStr.Null,
        webhook_url: Db.NullStr.Null,
        webhook_retries: Db.NullI64.Null,
        webhook_active: Db.NullBool.Null,
        webhook_meta_json: Db.NullStr.Null,
        sms_phone: Db.NullStr.Null,
        sms_urgent: Db.NullBool.Null,
    }
    match Queries.decode_delivery_target_opt_wire(w) {
        Ok(Null) => Bool.True
        _ => Bool.False
    }
}

# :one_exec pure decoder: 0 rows -> NotFound, 1 row -> Found, 2 rows -> Err(LimitExceeded)
expect {
    raw_zero = "{\"ok\":{\"changes\":0,\"last_insert_rowid\":0,\"rows\":[],\"revision\":1,\"epoch\":\"e\",\"events\":[]}}"
    match Queries.decode_update_notification_target_result(raw_zero) {
        Ok(res) =>
            match res.row {
                NotFound => res.changes == 0
                Found(_) => Bool.False
            }
        Err(_) => Bool.False
    }
}

expect {
    row1 = "{\"id\":1,\"account_id\":1,\"kind\":\"noop\",\"email_to\":null,\"email_subject\":null,\"webhook_url\":null,\"webhook_retries\":null,\"webhook_active\":null,\"webhook_meta_json\":null,\"sms_phone\":null,\"sms_urgent\":null,\"created_at\":\"2026-01-01T00:00:00.000Z\"}"
    raw_one = "{\"ok\":{\"changes\":1,\"last_insert_rowid\":0,\"rows\":[${row1}],\"revision\":1,\"epoch\":\"e\",\"events\":[]}}"
    match Queries.decode_update_notification_target_result(raw_one) {
        Ok(res) =>
            match res.row {
                Found(r) => r.id == 1 and r.target == Noop
                NotFound => Bool.False
            }
        Err(_) => Bool.False
    }
}

expect {
    row1 = "{\"id\":1,\"account_id\":1,\"kind\":\"noop\",\"email_to\":null,\"email_subject\":null,\"webhook_url\":null,\"webhook_retries\":null,\"webhook_active\":null,\"webhook_meta_json\":null,\"sms_phone\":null,\"sms_urgent\":null,\"created_at\":\"2026-01-01T00:00:00.000Z\"}"
    row2 = "{\"id\":2,\"account_id\":1,\"kind\":\"noop\",\"email_to\":null,\"email_subject\":null,\"webhook_url\":null,\"webhook_retries\":null,\"webhook_active\":null,\"webhook_meta_json\":null,\"sms_phone\":null,\"sms_urgent\":null,\"created_at\":\"2026-01-01T00:00:00.000Z\"}"
    raw_two = "{\"ok\":{\"changes\":2,\"last_insert_rowid\":0,\"rows\":[${row1},${row2}],\"revision\":1,\"epoch\":\"e\",\"events\":[]}}"
    match Queries.decode_update_notification_target_result(raw_two) {
        Err(LimitExceeded(msg)) => msg.contains(":one_exec") and msg.contains("2")
        _ => Bool.False
    }
}

# :many(3) pure decoder: 3 rows -> Ok, 4 rows -> Err(LimitExceeded)
expect {
    r = "{\"id\":1,\"account_id\":1,\"kind\":\"noop\",\"email_to\":null,\"email_subject\":null,\"webhook_url\":null,\"webhook_retries\":null,\"webhook_active\":null,\"webhook_meta_json\":null,\"sms_phone\":null,\"sms_urgent\":null,\"created_at\":\"2026-01-01T00:00:00.000Z\"}"
    raw_three = "{\"ok\":{\"rows\":[${r},${r},${r}],\"row_count\":3,\"cursor\":{\"epoch\":\"e\",\"revision\":1}}}"
    raw_four = "{\"ok\":{\"rows\":[${r},${r},${r},${r}],\"row_count\":4,\"cursor\":{\"epoch\":\"e\",\"revision\":1}}}"
    ok3 =
        match Queries.decode_list_account_notifications_result(raw_three) {
            Ok(res) => res.rows.len() == 3
            Err(_) => Bool.False
        }
    err4 =
        match Queries.decode_list_account_notifications_result(raw_four) {
            Err(LimitExceeded(msg)) => msg.contains("cap is 3")
            _ => Bool.False
        }
    ok3 and err4
}

# :many_exec(2) pure decoder: 2 rows -> Ok, 3 rows -> Err(LimitExceeded)
expect {
    r = "{\"id\":1,\"account_id\":1,\"kind\":\"noop\",\"email_to\":null,\"email_subject\":null,\"webhook_url\":null,\"webhook_retries\":null,\"webhook_active\":null,\"webhook_meta_json\":null,\"sms_phone\":null,\"sms_urgent\":null,\"created_at\":\"2026-01-01T00:00:00.000Z\"}"
    raw_two = "{\"ok\":{\"changes\":2,\"last_insert_rowid\":0,\"rows\":[${r},${r}],\"revision\":1,\"epoch\":\"e\",\"events\":[]}}"
    raw_three = "{\"ok\":{\"changes\":3,\"last_insert_rowid\":0,\"rows\":[${r},${r},${r}],\"revision\":1,\"epoch\":\"e\",\"events\":[]}}"
    ok2 =
        match Queries.decode_update_account_notifications_capped_result(raw_two) {
            Ok(res) => res.rows.len() == 2
            Err(_) => Bool.False
        }
    err3 =
        match Queries.decode_update_account_notifications_capped_result(raw_three) {
            Err(LimitExceeded(msg)) => msg.contains("cap is 2")
            _ => Bool.False
        }
    ok2 and err3
}
'''
            (tdir / "UnionUnitTest.roc").write_text(roc_test_src, encoding="utf-8")

            for opt in ("dev", "interpreter"):
                rt = subprocess.run(
                    ["roc", "test", f"--opt={opt}", "--verbose", str(tdir / "UnionUnitTest.roc")],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(
                    rt.returncode,
                    0,
                    f"roc test --opt={opt} failed:\n{rt.stdout}\n{rt.stderr}",
                )
                self.assertIn("All (11) tests passed", rt.stdout)

    # ------------------------------------------------------------------
    # 3. Full compiled Roc v1 -> v2 reopening, additive variant, guards,
    #    :one_exec rollback & :many(N) / :many_exec(N) caps on ONE SQLite DB
    # ------------------------------------------------------------------
    def test_03_compiled_roc_v1_v2_reopen_additive_variant_guards_and_caps(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rf_sql_unions_e2e_") as td:
            tdir = Path(td)
            db_path = tdir / "shared.sqlite"
            v1_bin = stage_and_build_fixture(V1_DIR, tdir / "v1_app", tdir / "app_v1")
            v2_bin = stage_and_build_fixture(V2_DIR, tdir / "v2_app", tdir / "app_v2")

            # ==============================================================
            # Phase A: Compiled v1 binary writes & reads all v1 variants,
            # JSON column unions, :one_exec (0/1/>1), :many(3), :many_exec(2)
            # ==============================================================
            proc_v1, port_v1 = listener(v1_bin, ROC_WEB_DB=str(db_path))
            try:
                st, h = http_json(port_v1, "GET", "/health")
                self.assertEqual((st, h["version"]), (200, "v1"))

                # 1. Accounts with JSON column tag unions (Free / Pro / Enterprise)
                st, a1 = http_json(port_v1, "POST", "/accounts", {"slug": "alpha", "tier": "pro", "seats": 12})
                self.assertEqual(st, 200, a1)
                self.assertEqual((a1["id"], a1["tier"]), (1, "pro:12"))

                st, a2 = http_json(port_v1, "POST", "/accounts", {"slug": "beta", "tier": "enterprise", "org": "core", "sso": 1})
                self.assertEqual(st, 200, a2)
                self.assertEqual((a2["id"], a2["tier"]), (2, "enterprise:core:sso"))

                st, a3 = http_json(port_v1, "POST", "/accounts", {"slug": "empty", "tier": "free"})
                self.assertEqual(st, 200, a3)
                self.assertEqual((a3["id"], a3["tier"]), (3, "free"))

                # NullUnion via LEFT JOIN before setting default -> "null"
                st, acct_null = http_json(port_v1, "GET", "/accounts/default", {"account_id": 1})
                self.assertEqual(st, 200, acct_null)
                self.assertEqual(acct_null["tier"], "pro:12")
                self.assertEqual(acct_null["default_target"], "null")

                # 2. Safe writes from EVERY v1 variant (Noop, Email, Webhook + nested JSON, tx-create)
                st, n1 = http_json(port_v1, "POST", "/notifications", {"account_id": 1, "kind": "noop"})
                self.assertEqual(st, 200, n1)
                self.assertEqual((n1["id"], n1["target"]), (1, "noop"))

                st, n2 = http_json(
                    port_v1,
                    "POST",
                    "/notifications",
                    {"account_id": 1, "kind": "email", "to": "alice@example.com", "subject": "Alert"},
                )
                self.assertEqual(st, 200, n2)
                self.assertEqual((n2["id"], n2["target"]), (2, "email:alice@example.com:Alert"))

                st, n3 = http_json(
                    port_v1,
                    "POST",
                    "/notifications/tx-create",
                    {
                        "account_id": 1,
                        "kind": "webhook",
                        "url": "https://hooks.example.com/a",
                        "retries": 4,
                        "active": 1,
                        "meta": 1,
                        "timeout_ms": 3000,
                        "verify_tls": 1,
                    },
                )
                self.assertEqual(st, 200, n3)
                self.assertTrue(n3["committed"])
                self.assertEqual((n3["id"], n3["target"]), (3, "webhook:https://hooks.example.com/a:4:1:3000/tls"))

                # Account 2 gets 1 row (for :one_exec 1-row success + NullUnion test)
                st, n4 = http_json(
                    port_v1,
                    "POST",
                    "/notifications",
                    {"account_id": 2, "kind": "email", "to": "beta@example.com"},
                )
                self.assertEqual(st, 200, n4)
                self.assertEqual((n4["id"], n4["target"]), (4, "email:beta@example.com:<none>"))

                # Set account 1 default to webhook n3 -> LEFT JOIN NullUnion returns Value(Webhook(...))
                st, _ = http_json(port_v1, "POST", "/accounts/default", {"account_id": 1, "notification_id": 3})
                self.assertEqual(st, 200)
                st, acct_def = http_json(port_v1, "GET", "/accounts/default", {"account_id": 1})
                self.assertEqual(st, 200, acct_def)
                self.assertEqual(acct_def["default_target"], "webhook:https://hooks.example.com/a:4:1:3000/tls")

                # Whole-row union (-- row: Union(DeliveryTarget))
                st, row_only = http_json(port_v1, "GET", "/notifications/target", {"id": 2})
                self.assertEqual(st, 200, row_only)
                self.assertEqual(row_only["target"], "email:alice@example.com:Alert")

                # 3. :many(3) succeeds at exact cap (3 rows)
                st, lst3 = http_json(port_v1, "GET", "/notifications/list", {"account_id": 1})
                self.assertEqual(st, 200, lst3)
                self.assertEqual(lst3["row_count"], 3)
                self.assertEqual(
                    [i["target"] for i in lst3["items"]],
                    [
                        "noop",
                        "email:alice@example.com:Alert",
                        "webhook:https://hooks.example.com/a:4:1:3000/tls",
                    ],
                )

                # 4. :one_exec detects 0 rows (NotFound), 1 row (Found), and >1 rows (LimitExceeded + rollback!)
                st, zero_upd = http_json(
                    port_v1, "POST", "/notifications/update", {"id": 99999, "kind": "noop"}
                )
                self.assertEqual(st, 200, zero_upd)
                self.assertFalse(zero_upd["found"])
                self.assertEqual(zero_upd["changes"], 0)

                st, zero_acct = http_json(
                    port_v1, "POST", "/notifications/update-account-one", {"account_id": 3, "kind": "noop"}
                )
                self.assertEqual(st, 200, zero_acct)
                self.assertFalse(zero_acct["found"])
                self.assertEqual(zero_acct["changes"], 0)

                # Account 2 has exactly 1 row -> :one_exec transitions Email -> Webhook cleanly
                st, one_acct = http_json(
                    port_v1,
                    "POST",
                    "/notifications/update-account-one",
                    {"account_id": 2, "kind": "webhook", "url": "https://hooks.example.com/b", "retries": 2, "active": 0},
                )
                self.assertEqual(st, 200, one_acct)
                self.assertTrue(one_acct["found"])
                self.assertEqual(one_acct["changes"], 1)
                self.assertEqual(one_acct["target"], "webhook:https://hooks.example.com/b:2:0:none")

                # Account 1 has 3 rows -> :one_exec MUST fail with LimitExceeded AND roll back!
                st, multi_acct = http_json(
                    port_v1,
                    "POST",
                    "/notifications/update-account-one",
                    {"account_id": 1, "kind": "noop"},
                )
                self.assertEqual(st, 422, multi_acct)
                self.assertEqual(multi_acct["error_kind"], "LimitExceeded")

                # Confirm account 1's 3 rows were rolled back (still Noop, Email, Webhook!)
                st, lst_after_rb = http_json(port_v1, "GET", "/notifications/list", {"account_id": 1})
                self.assertEqual(st, 200, lst_after_rb)
                self.assertEqual(
                    [i["target"] for i in lst_after_rb["items"]],
                    [
                        "noop",
                        "email:alice@example.com:Alert",
                        "webhook:https://hooks.example.com/a:4:1:3000/tls",
                    ],
                )

                # 5. :many_exec(2) cap: succeeds on 2 rows (add 2nd row to account 2), fails+rolls back on 3 rows (account 1)
                st, n5 = http_json(port_v1, "POST", "/notifications", {"account_id": 2, "kind": "noop"})
                self.assertEqual(st, 200, n5)
                st, cap_ok = http_json(
                    port_v1,
                    "POST",
                    "/notifications/update-account-capped",
                    {"account_id": 2, "kind": "email", "to": "batch@example.com", "subject": "Bulk"},
                )
                self.assertEqual(st, 200, cap_ok)
                self.assertEqual(cap_ok["changes"], 2)
                self.assertEqual(len(cap_ok["items"]), 2)

                # Account 1 has 3 rows -> :many_exec(2) MUST reject & roll back!
                st, cap_fail = http_json(
                    port_v1,
                    "POST",
                    "/notifications/update-account-capped",
                    {"account_id": 1, "kind": "noop"},
                )
                self.assertEqual(st, 422, cap_fail)
                self.assertEqual(cap_fail["error_kind"], "LimitExceeded")

                # Add a 4th row to account 1 -> :many(3) MUST reject with LimitExceeded!
                st, n6 = http_json(
                    port_v1,
                    "POST",
                    "/notifications",
                    {"account_id": 1, "kind": "email", "to": "fourth@example.com"},
                )
                self.assertEqual(st, 200, n6)
                st, over_cap = http_json(port_v1, "GET", "/notifications/list", {"account_id": 1})
                self.assertEqual(st, 422, over_cap)
                self.assertEqual(over_cap["error_kind"], "LimitExceeded")
            finally:
                self.assertEqual(stop(proc_v1), 0)

            # Verify raw SQLite directly after v1 shutdown: inactive variant columns are NULL!
            with sqlite3.connect(db_path) as con:
                row_n4 = con.execute(
                    "SELECT kind, email_to, email_subject, webhook_url, webhook_retries, webhook_active, webhook_meta_json "
                    "FROM notifications WHERE id = 4"
                ).fetchone()
                self.assertEqual(row_n4, ("email", "batch@example.com", "Bulk", None, None, None, None))
                row_n1 = con.execute(
                    "SELECT kind, email_to, email_subject, webhook_url, webhook_retries, webhook_active, webhook_meta_json "
                    "FROM notifications WHERE id = 1"
                ).fetchone()
                self.assertEqual(row_n1, ("noop", None, None, None, None, None, None))

            # ==============================================================
            # Phase B: Strict append-only v1 -> v2 upgrade rehearsal on live DB
            # ==============================================================
            reh = json.loads(
                run_db_cli(
                    "rehearse",
                    "--migrations",
                    str(V2_DIR / "db" / "migrations"),
                    "--from-db",
                    str(db_path),
                    "--queries",
                    str(V2_DIR / "db" / "queries.sql"),
                    "--strict-append-only",
                    "--json",
                ).stdout
            )
            self.assertTrue(reh["ok"])
            self.assertTrue(reh["clean_rehearsal"]["all_append_only"])
            self.assertTrue(reh["upgrade_rehearsal"]["deterministic"])
            self.assertEqual(reh["upgrade_rehearsal"]["from_version"], 1)
            self.assertEqual(reh["upgrade_rehearsal"]["to_version"], 2)
            self.assertEqual(reh["upgrade_rehearsal"]["applied"], [2])

            # ==============================================================
            # Phase C: Compiled v2 binary reopens SAME SQLite file, upgrades
            # v1 -> v2, reads all historical v1 rows, writes/transitions Sms!
            # ==============================================================
            proc_v2, port_v2 = listener(v2_bin, ROC_WEB_DB=str(db_path))
            try:
                st, h2 = http_json(port_v2, "GET", "/health")
                self.assertEqual((st, h2["version"]), (200, "v2"))

                # All 6 historical v1 rows decode cleanly under v2!
                st, all_v1_rows = http_json(port_v2, "GET", "/notifications/all")
                self.assertEqual(st, 200, all_v1_rows)
                self.assertEqual(all_v1_rows["row_count"], 6)
                targets_by_id = {item["id"]: item["target"] for item in all_v1_rows["items"]}
                self.assertEqual(targets_by_id[1], "noop")
                self.assertEqual(targets_by_id[2], "email:alice@example.com:Alert")
                self.assertEqual(targets_by_id[3], "webhook:https://hooks.example.com/a:4:1:3000/tls")
                self.assertEqual(targets_by_id[4], "email:batch@example.com:Bulk")
                self.assertEqual(targets_by_id[5], "email:batch@example.com:Bulk")
                self.assertEqual(targets_by_id[6], "email:fourth@example.com:<none>")

                # Write new v2 additive Sms variant rows
                st, n7 = http_json(
                    port_v2,
                    "POST",
                    "/notifications",
                    {"account_id": 3, "kind": "sms", "phone": "+15550199", "urgent": 1},
                )
                self.assertEqual(st, 200, n7)
                self.assertEqual((n7["id"], n7["target"]), (7, "sms:+15550199:urgent"))

                # Read whole-row Sms union via -- row: Union(DeliveryTarget)
                st, sms_row = http_json(port_v2, "GET", "/notifications/target", {"id": 7})
                self.assertEqual(st, 200, sms_row)
                self.assertEqual(sms_row["target"], "sms:+15550199:urgent")

                # Point account 3 default to Sms row -> LEFT JOIN NullUnion + JSON AccountTier
                st, _ = http_json(port_v2, "POST", "/accounts/default", {"account_id": 3, "notification_id": 7})
                self.assertEqual(st, 200)
                st, acct3_def = http_json(port_v2, "GET", "/accounts/default", {"account_id": 3})
                self.assertEqual(st, 200, acct3_def)
                self.assertEqual(acct3_def["tier"], "free")
                self.assertEqual(acct3_def["default_target"], "sms:+15550199:urgent")

                # Transition pre-existing v1 Email row (id=6) -> v2 Sms via prefixed :one_exec
                st, upd_sms = http_json(
                    port_v2,
                    "POST",
                    "/notifications/update",
                    {"id": 6, "kind": "sms", "phone": "+15550200", "urgent": 0},
                )
                self.assertEqual(st, 200, upd_sms)
                self.assertTrue(upd_sms["found"])
                self.assertEqual(upd_sms["target"], "sms:+15550200:normal")

                # Transition v2 Sms row (id=6) -> Noop (must NULL out sms_phone & sms_urgent)
                st, upd_noop = http_json(
                    port_v2,
                    "POST",
                    "/notifications/update",
                    {"id": 6, "kind": "noop"},
                )
                self.assertEqual(st, 200, upd_noop)
                self.assertEqual(upd_noop["target"], "noop")
            finally:
                self.assertEqual(stop(proc_v2), 0)

            # Verify raw SQLite directly: transitions cleared all old variant columns to NULL!
            with sqlite3.connect(db_path) as con:
                row_n7 = con.execute(
                    "SELECT kind, email_to, email_subject, webhook_url, webhook_retries, webhook_active, "
                    "webhook_meta_json, sms_phone, sms_urgent FROM notifications WHERE id = 7"
                ).fetchone()
                self.assertEqual(row_n7, ("sms", None, None, None, None, None, None, "+15550199", 1))
                row_n6 = con.execute(
                    "SELECT kind, email_to, email_subject, webhook_url, webhook_retries, webhook_active, "
                    "webhook_meta_json, sms_phone, sms_urgent FROM notifications WHERE id = 6"
                ).fetchone()
                self.assertEqual(row_n6, ("noop", None, None, None, None, None, None, None, None))

            # ==============================================================
            # Phase D: Reopen v2 DB with compiled v1 binary -> v1 reads v1
            # rows cleanly and guards/rejects unknown v2 'sms' tag!
            # ==============================================================
            proc_v1_again, port_v1_again = listener(v1_bin, ROC_WEB_DB=str(db_path))
            try:
                st, old_email = http_json(port_v1_again, "GET", "/notifications/get", {"id": 2})
                self.assertEqual(st, 200, old_email)
                self.assertEqual(old_email["target"], "email:alice@example.com:Alert")

                st, unknown_sms = http_json(port_v1_again, "GET", "/notifications/get", {"id": 7})
                self.assertEqual(st, 422, unknown_sms)
                self.assertEqual(unknown_sms["error_kind"], "DecodeError")
                self.assertIn("unknown tag 'sms'", unknown_sms["message"])
                self.assertIn("column 'kind'", unknown_sms["message"])
            finally:
                self.assertEqual(stop(proc_v1_again), 0)

            # ==============================================================
            # Phase E: Corrupt rows directly in SQLite and verify compiled v2
            # binary guards EVERY unknown tag & mismatched/malformed field!
            # ==============================================================
            with sqlite3.connect(db_path) as con:
                con.execute("PRAGMA foreign_keys = ON;")
                # 1. Unknown tag
                cur = con.execute(
                    "INSERT INTO notifications (account_id, kind) VALUES (3, 'carrier_pigeon')"
                )
                id_unknown_tag = cur.lastrowid
                # 2. Missing required field (email without email_to)
                cur = con.execute(
                    "INSERT INTO notifications (account_id, kind, email_to) VALUES (3, 'email', NULL)"
                )
                id_missing_req = cur.lastrowid
                # 3. Unexpected foreign column (email with stray webhook_url)
                cur = con.execute(
                    "INSERT INTO notifications (account_id, kind, email_to, webhook_url) "
                    "VALUES (3, 'email', 'ok@example.com', 'https://stray.example')"
                )
                id_foreign_field = cur.lastrowid
                # 4. Unit variant with unexpected non-NULL v2 column (noop with sms_phone)
                cur = con.execute(
                    "INSERT INTO notifications (account_id, kind, sms_phone) "
                    "VALUES (3, 'noop', '+15559999')"
                )
                id_unit_foreign = cur.lastrowid
                # 5. Malformed nested JSON inside Webhook variant's meta column
                cur = con.execute(
                    "INSERT INTO notifications (account_id, kind, webhook_url, webhook_retries, webhook_active, webhook_meta_json) "
                    "VALUES (3, 'webhook', 'https://hooks.example.com/bad', 1, 1, '{\"timeout_ms\":\"not_int\"}')"
                )
                id_bad_nested_json = cur.lastrowid
                con.commit()

            proc_v2_guard, port_v2_guard = listener(v2_bin, ROC_WEB_DB=str(db_path))
            try:
                guard_checks = [
                    (id_unknown_tag, ["union 'DeliveryTarget'", "unknown tag 'carrier_pigeon'", "column 'kind'"]),
                    (id_missing_req, ["variant 'Email'", "required column 'email_to'", "field 'to'"]),
                    (id_foreign_field, ["variant 'Email'", "unexpected non-NULL", "column 'webhook_url'"]),
                    (id_unit_foreign, ["variant 'Noop'", "unexpected non-NULL", "column 'sms_phone'"]),
                    (id_bad_nested_json, ["variant 'Webhook'", "column 'webhook_meta_json'", "field 'meta'"]),
                ]
                for row_id, expected_fragments in guard_checks:
                    with self.subTest(corrupted_row_id=row_id):
                        st, body = http_json(port_v2_guard, "GET", "/notifications/get", {"id": row_id})
                        self.assertEqual(st, 422, body)
                        self.assertEqual(body["error_kind"], "DecodeError")
                        for frag in expected_fragments:
                            self.assertIn(frag, body["message"], body)
            finally:
                self.assertEqual(stop(proc_v2_guard), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
