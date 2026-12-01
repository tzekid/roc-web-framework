#!/usr/bin/env python3
"""
End-to-end and native concurrency test suite for request-scoped interactive
read and write transaction leases (`native/storage.c`, `platform/Db.roc`,
and compiled Roc handler `tests/fixtures/lease/main.roc`).

Run:
    python3 tests/leases.py
"""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "lease" / "main.roc"


def build_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    if sys.platform == "darwin" and Path("/opt/homebrew/bin").is_dir():
        cur = env.get("PATH", "")
        if not cur.startswith("/opt/homebrew/bin:"):
            env["PATH"] = f"/opt/homebrew/bin:{cur}"
    if extra:
        env.update(extra)
    return env


def pkg_flags(pkg: str, flag: str) -> list[str]:
    out = subprocess.check_output(["pkg-config", flag, pkg], text=True, env=build_env()).strip()
    return out.split() if out else []


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def http_req(
    port: int,
    method: str,
    target: str,
    body: bytes = b"",
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, target, body=body)
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, raw
    finally:
        conn.close()


def http_json(
    port: int,
    method: str,
    target: str,
    timeout: float = 10.0,
) -> tuple[int, dict[str, Any]]:
    status, _, raw = http_req(port, method, target, timeout=timeout)
    try:
        return status, json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise AssertionError(f"Non-JSON reply ({status}) from {method} {target}: {raw!r}") from exc


def start_fixture(
    binary: Path,
    db_path: Path,
    extra_env: dict[str, str] | None = None,
) -> tuple[subprocess.Popen[bytes], int]:
    port = free_port()
    env = build_env(
        {
            "ROC_WEB_ADDRESS": "127.0.0.1",
            "ROC_WEB_PORT": str(port),
            "ROC_WEB_DB": str(db_path),
            "ROC_WEB_JOBS": "16",
            "ROC_WEB_CONNECTIONS": "64",
        }
    )
    if extra_env:
        env.update(extra_env)
    proc = subprocess.Popen(
        [str(binary)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(
                f"Fixture exited prematurely ({proc.returncode}):\nstdout={out.decode(errors='replace')}\nstderr={err.decode(errors='replace')}"
            )
        try:
            st, _, raw = http_req(port, "GET", "/ping", timeout=1.0)
            if st == 200 and raw == b"pong":
                return proc, port
        except OSError:
            time.sleep(0.03)
    proc.kill()
    out, err = proc.communicate(timeout=2)
    raise RuntimeError(
        f"Fixture did not listen on port {port} in time:\nstdout={out.decode(errors='replace')}\nstderr={err.decode(errors='replace')}"
    )


def stop_fixture(proc: subprocess.Popen[bytes], port: int) -> int:
    try:
        http_req(port, "GET", "/stop", timeout=3.0)
    except Exception:
        pass
    try:
        rc = proc.wait(timeout=8.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = proc.wait(timeout=3.0)
    if proc.stdout:
        proc.stdout.close()
    if proc.stderr:
        proc.stderr.close()
    return rc


NATIVE_C_LEASE_TEST = r"""
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "storage.h"

#include <sqlite3.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

static int g_failures = 0;

static void check_cond(bool cond, const char *msg, const char *detail) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s (detail=%s)\n", msg, detail ? detail : "<null>");
        g_failures++;
    }
}

static bool has_substr(const char *hay, const char *needle) {
    return hay && needle && strstr(hay, needle) != NULL;
}

static bool extract_json_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        out[i++] = *p++;
    }
    out[i] = '\0';
    return *p == '"';
}

static bool extract_json_i64(const char *json, const char *key, int64_t *out) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    char *end = NULL;
    long long v = strtoll(p, &end, 10);
    if (!end || end == p) return false;
    *out = (int64_t)v;
    return true;
}

static void set_env_var(const char *k, const char *v) {
    if (v) uv_os_setenv(k, v);
    else uv_os_unsetenv(k);
}

static int query_pragma_sync(const char *db_path) {
    sqlite3 *db = NULL;
    if (sqlite3_open(db_path, &db) != SQLITE_OK) return -1;
    sqlite3_stmt *s = NULL;
    int val = -1;
    if (sqlite3_prepare_v2(db, "PRAGMA synchronous;", -1, &s, NULL) == SQLITE_OK) {
        if (sqlite3_step(s) == SQLITE_ROW) val = sqlite3_column_int(s, 0);
        sqlite3_finalize(s);
    }
    sqlite3_close(db);
    return val;
}

static void test_synchronous_setting(const char *dir) {
    char p1[512], p2[512], p3[512];
    snprintf(p1, sizeof(p1), "%s/sync_default.db", dir);
    snprintf(p2, sizeof(p2), "%s/sync_normal.db", dir);
    snprintf(p3, sizeof(p3), "%s/sync_bad.db", dir);

    /* 1. Default -> FULL */
    set_env_var("ROC_WEB_DB", p1);
    set_env_var("ROC_WEB_DB_SYNCHRONOUS", NULL);
    char *r = rf_storage("db.info", "{}");
    check_cond(has_substr(r, "\"ok\":"), "sync default init ok", r);
    check_cond(has_substr(r, "\"max_lease_ms\":"), "info exposes max_lease_ms", r);
    check_cond(has_substr(r, "\"active_write_lease\":false"), "info exposes active_write_lease", r);
    check_cond(has_substr(r, "\"active_read_leases\":0"), "info exposes active_read_leases", r);
    rf_storage_free(r);
    rf_storage_shutdown();

    /* 2. NORMAL accepted */
    set_env_var("ROC_WEB_DB", p2);
    set_env_var("ROC_WEB_DB_SYNCHRONOUS", "NORMAL");
    r = rf_storage("db.info", "{}");
    check_cond(has_substr(r, "\"ok\":"), "sync NORMAL init ok", r);
    rf_storage_free(r);
    rf_storage_shutdown();
    check_cond(query_pragma_sync(p2) >= 0, "sync NORMAL db readable", p2);

    /* 3. Invalid rejected */
    set_env_var("ROC_WEB_DB", p3);
    set_env_var("ROC_WEB_DB_SYNCHRONOUS", "OFF");
    r = rf_storage("db.info", "{}");
    check_cond(has_substr(r, "ROC_WEB_DB_SYNCHRONOUS must be FULL or NORMAL"), "sync invalid rejected", r);
    rf_storage_free(r);
    set_env_var("ROC_WEB_DB_SYNCHRONOUS", NULL);
    rf_storage_shutdown();
}

typedef struct {
    char token[128];
    uint64_t gen;
    bool exec_rejected;
    bool commit_rejected;
    bool rollback_rejected;
    bool query_rejected;
} steal_ctx;

static void thief_worker(void *arg) {
    steal_ctx *ctx = (steal_ctx *)arg;
    uint64_t sid = rf_storage_scope_enter(ctx->gen);
    char payload[512];

    snprintf(payload, sizeof(payload), "{\"lease\":\"%s\",\"sql\":\"INSERT INTO items(name) VALUES('stolen');\"}", ctx->token);
    char *r = rf_storage("db.tx_exec", payload);
    ctx->exec_rejected = has_substr(r, "lease_ownership:");
    rf_storage_free(r);

    snprintf(payload, sizeof(payload), "{\"lease\":\"%s\",\"sql\":\"SELECT COUNT(*) AS c FROM items;\"}", ctx->token);
    r = rf_storage("db.tx_query", payload);
    ctx->query_rejected = has_substr(r, "lease_ownership:");
    rf_storage_free(r);

    snprintf(payload, sizeof(payload), "{\"lease\":\"%s\"}", ctx->token);
    r = rf_storage("db.tx_commit", payload);
    ctx->commit_rejected = has_substr(r, "lease_ownership:");
    rf_storage_free(r);

    r = rf_storage("db.tx_rollback", payload);
    ctx->rollback_rejected = has_substr(r, "lease_ownership:");
    rf_storage_free(r);

    rf_storage_scope_leave(sid);
}

typedef struct {
    bool ok;
    char resp[512];
} waiter_ctx;

static void waiter_writer_worker(void *arg) {
    waiter_ctx *ctx = (waiter_ctx *)arg;
    uint64_t sid = rf_storage_scope_enter(77);
    char *r = rf_storage(
        "db.command",
        "{\"statements\":[{\"sql\":\"INSERT INTO items(name) VALUES('after_reap');\"}]}");
    ctx->ok = has_substr(r, "\"ok\":");
    snprintf(ctx->resp, sizeof(ctx->resp), "%s", r ? r : "");
    rf_storage_free(r);
    rf_storage_scope_leave(sid);
}

static void waiter_reader_worker(void *arg) {
    waiter_ctx *ctx = (waiter_ctx *)arg;
    uint64_t sid = rf_storage_scope_enter(88);
    char *r = rf_storage("db.query", "{\"sql\":\"SELECT COUNT(*) AS c FROM items;\"}");
    ctx->ok = has_substr(r, "\"ok\":");
    snprintf(ctx->resp, sizeof(ctx->resp), "%s", r ? r : "");
    rf_storage_free(r);
    rf_storage_scope_leave(sid);
}

static void test_leases_core_and_reaping(const char *dir) {
    char dbp[512];
    snprintf(dbp, sizeof(dbp), "%s/leases_core.db", dir);
    set_env_var("ROC_WEB_DB", dbp);
    set_env_var("ROC_WEB_DB_MAX_LEASE_MS", "250");
    set_env_var("ROC_WEB_DB_MAX_READERS", "1");
    set_env_var("ROC_WEB_DB_WRITE_WAIT_MS", "2000");
    set_env_var("ROC_WEB_DB_READ_WAIT_MS", "2000");

    char *r = rf_storage(
        "db.migrate",
        "{\"migrations\":[{\"version\":1,\"name\":\"init\",\"checksum\":\"c1\","
        "\"statements\":[\"CREATE TABLE items(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);\","
        "\"CREATE TABLE balances(id TEXT PRIMARY KEY, amt INTEGER NOT NULL);\","
        "\"INSERT INTO balances(id, amt) VALUES('a', 100), ('b', 50);\"]}]}");
    check_cond(has_substr(r, "\"ok\":"), "migrate core db", r);
    rf_storage_free(r);

    /* 1. Write lease clamping, authorizer, read-your-own-writes, ownership isolation, commit */
    uint64_t s1 = rf_storage_scope_enter(100);
    r = rf_storage("db.tx_begin", "{\"mode\":\"write\",\"timeout_ms\":99999}");
    check_cond(has_substr(r, "\"ok\":"), "tx_begin write", r);
    check_cond(has_substr(r, "\"expires_in_ms\":250"), "lease duration clamped to ROC_WEB_DB_MAX_LEASE_MS", r);
    char tok[128] = "";
    check_cond(extract_json_str(r, "lease", tok, sizeof(tok)) && strlen(tok) == 64, "64-hex lease token", r);
    rf_storage_free(r);

    check_cond(rf_storage_scope_has_lease() == 2, "scope_has_lease == 2 for write lease", NULL);

    /* db.info works even while current scope holds write lease (no deadlock/lock inversion!) */
    r = rf_storage("db.info", "{}");
    check_cond(has_substr(r, "\"active_write_lease\":true"), "db.info mid-write-lease succeeds", r);
    rf_storage_free(r);

    /* Nested tx_begin / non-tx exec rejected immediately */
    r = rf_storage("db.tx_begin", "{\"mode\":\"read\"}");
    check_cond(has_substr(r, "lease_conflict:"), "nested read inside write rejected", r);
    rf_storage_free(r);
    r = rf_storage("db.exec", "{\"sql\":\"INSERT INTO items(name) VALUES('x');\"}");
    check_cond(has_substr(r, "lease_conflict:"), "non-tx exec inside write rejected", r);
    rf_storage_free(r);

    /* Out-of-band COMMIT blocked by authorizer */
    char buf[512];
    snprintf(buf, sizeof(buf), "{\"lease\":\"%s\",\"sql\":\"COMMIT;\"}", tok);
    r = rf_storage("db.tx_exec", buf);
    check_cond(has_substr(r, "authorizer_denied:"), "authorizer blocks COMMIT inside tx_exec", r);
    rf_storage_free(r);

    /* Insert uncommitted item */
    snprintf(buf, sizeof(buf), "{\"lease\":\"%s\",\"sql\":\"INSERT INTO items(name) VALUES('committed_item');\"}", tok);
    r = rf_storage("db.tx_exec", buf);
    check_cond(has_substr(r, "\"changes\":1"), "tx_exec insert", r);
    rf_storage_free(r);

    /* Cross-thread thief (same generation AND different scope) rejected */
    steal_ctx st;
    memset(&st, 0, sizeof(st));
    snprintf(st.token, sizeof(st.token), "%s", tok);
    st.gen = 100;
    uv_thread_t th;
    uv_thread_create(&th, thief_worker, &st);
    uv_thread_join(&th);
    check_cond(st.exec_rejected && st.query_rejected && st.commit_rejected && st.rollback_rejected,
               "cross-request thief rejected for all tx ops", NULL);

    /* Nested different generation on same thread also rejected */
    uint64_t s_other_gen = rf_storage_scope_enter(200);
    snprintf(buf, sizeof(buf), "{\"lease\":\"%s\"}", tok);
    r = rf_storage("db.tx_commit", buf);
    check_cond(has_substr(r, "lease_ownership:"), "different generation cannot commit parent lease", r);
    rf_storage_free(r);
    rf_storage_scope_leave(s_other_gen);

    /* Commit with event */
    snprintf(buf, sizeof(buf),
             "{\"lease\":\"%s\",\"events\":[{\"stream\":\"s\",\"type\":\"t\",\"payload\":{\"k\":1}}]}", tok);
    r = rf_storage("db.tx_commit", buf);
    check_cond(has_substr(r, "\"committed\":true") && has_substr(r, "\"revision\":1"), "tx_commit with event", r);
    rf_storage_free(r);
    check_cond(rf_storage_scope_has_lease() == 0, "scope_has_lease == 0 after commit", NULL);
    rf_storage_scope_leave(s1);

    /* 2. Scope exit cleanup rolls back leaked write lease */
    uint64_t s2 = rf_storage_scope_enter(101);
    r = rf_storage("db.tx_begin", "{\"mode\":\"write\"}");
    check_cond(extract_json_str(r, "lease", tok, sizeof(tok)), "tx_begin leak", r);
    rf_storage_free(r);
    snprintf(buf, sizeof(buf), "{\"lease\":\"%s\",\"sql\":\"INSERT INTO items(name) VALUES('leaked_row');\"}", tok);
    r = rf_storage("db.tx_exec", buf);
    check_cond(has_substr(r, "\"changes\":1"), "tx_exec leaked_row", r);
    rf_storage_free(r);
    /* Leave scope without commit or rollback */
    rf_storage_scope_leave(s2);

    r = rf_storage("db.query", "{\"sql\":\"SELECT COUNT(*) AS c FROM items WHERE name='leaked_row';\"}");
    check_cond(has_substr(r, "\"c\":0"), "leaked_row rolled back on scope_leave", r);
    rf_storage_free(r);

    /* 3. Generation abort rolls back active lease of that generation */
    uint64_t s3 = rf_storage_scope_enter(303);
    r = rf_storage("db.tx_begin", "{\"mode\":\"write\"}");
    check_cond(extract_json_str(r, "lease", tok, sizeof(tok)), "tx_begin gen abort", r);
    rf_storage_free(r);
    snprintf(buf, sizeof(buf), "{\"lease\":\"%s\",\"sql\":\"INSERT INTO items(name) VALUES('gen_aborted');\"}", tok);
    r = rf_storage("db.tx_exec", buf);
    rf_storage_free(r);
    rf_storage_abort_generation(303);
    snprintf(buf, sizeof(buf), "{\"lease\":\"%s\"}", tok);
    r = rf_storage("db.tx_commit", buf);
    check_cond(has_substr(r, "lease_invalid:"), "aborted generation lease cannot commit", r);
    rf_storage_free(r);
    rf_storage_scope_leave(s3);

    r = rf_storage("db.query", "{\"sql\":\"SELECT COUNT(*) AS c FROM items WHERE name='gen_aborted';\"}");
    check_cond(has_substr(r, "\"c\":0"), "gen_aborted rolled back", r);
    rf_storage_free(r);

    /* 4. Read lease snapshot isolation + readonly denial + anti-lock-inversion */
    uint64_t sr = rf_storage_scope_enter(400);
    r = rf_storage("db.tx_begin", "{\"mode\":\"read\",\"timeout_ms\":250}");
    check_cond(extract_json_str(r, "lease", tok, sizeof(tok)), "tx_begin read", r);
    rf_storage_free(r);
    check_cond(rf_storage_scope_has_lease() == 1, "scope_has_lease == 1 for read lease", NULL);

    /* Read -> Write lock inversion blocked immediately */
    r = rf_storage("db.tx_begin", "{\"mode\":\"write\"}");
    check_cond(has_substr(r, "lease_conflict:"), "read->write lock inversion blocked", r);
    rf_storage_free(r);

    /* tx_exec on read lease blocked with lease_readonly */
    snprintf(buf, sizeof(buf), "{\"lease\":\"%s\",\"sql\":\"INSERT INTO items(name) VALUES('no');\"}", tok);
    r = rf_storage("db.tx_exec", buf);
    check_cond(has_substr(r, "lease_readonly:"), "tx_exec on read lease denied", r);
    rf_storage_free(r);

    snprintf(buf, sizeof(buf), "{\"lease\":\"%s\"}", tok);
    r = rf_storage("db.tx_commit", buf);
    check_cond(has_substr(r, "\"committed\":true") && has_substr(r, "\"mode\":\"read\""), "read lease commit", r);
    rf_storage_free(r);
    rf_storage_scope_leave(sr);

    /* 5. Expired write lease is reaped by a waiting writer */
    uint64_t sw = rf_storage_scope_enter(500);
    r = rf_storage("db.tx_begin", "{\"mode\":\"write\",\"timeout_ms\":100}");
    check_cond(extract_json_str(r, "lease", tok, sizeof(tok)), "tx_begin expiring write", r);
    rf_storage_free(r);
    snprintf(buf, sizeof(buf), "{\"lease\":\"%s\",\"sql\":\"INSERT INTO items(name) VALUES('doomed_timeout');\"}", tok);
    r = rf_storage("db.tx_exec", buf);
    rf_storage_free(r);

    waiter_ctx wctx;
    memset(&wctx, 0, sizeof(wctx));
    uv_thread_t wt;
    uv_thread_create(&wt, waiter_writer_worker, &wctx);
    uv_sleep(220);
    uv_thread_join(&wt);
    check_cond(wctx.ok, "waiting writer reaped expired write lease and succeeded", wctx.resp);

    snprintf(buf, sizeof(buf), "{\"lease\":\"%s\"}", tok);
    r = rf_storage("db.tx_commit", buf);
    check_cond(has_substr(r, "lease_timeout:"), "expired write lease commit returns lease_timeout", r);
    rf_storage_free(r);
    rf_storage_scope_leave(sw);

    r = rf_storage("db.query", "{\"sql\":\"SELECT COUNT(*) AS c FROM items WHERE name='doomed_timeout';\"}");
    check_cond(has_substr(r, "\"c\":0"), "doomed_timeout rolled back on expiry", r);
    rf_storage_free(r);
    r = rf_storage("db.query", "{\"sql\":\"SELECT COUNT(*) AS c FROM items WHERE name='after_reap';\"}");
    check_cond(has_substr(r, "\"c\":1"), "after_reap committed after reap", r);
    rf_storage_free(r);

    /* 6. Expired read lease is reaped by waiting reader (max_readers=1) */
    uint64_t sr2 = rf_storage_scope_enter(600);
    r = rf_storage("db.tx_begin", "{\"mode\":\"read\",\"timeout_ms\":100}");
    check_cond(extract_json_str(r, "lease", tok, sizeof(tok)), "tx_begin expiring read", r);
    rf_storage_free(r);

    waiter_ctx rctx;
    memset(&rctx, 0, sizeof(rctx));
    uv_thread_t rt;
    uv_thread_create(&rt, waiter_reader_worker, &rctx);
    uv_sleep(220);
    uv_thread_join(&rt);
    check_cond(rctx.ok, "waiting reader reaped expired read lease and succeeded", rctx.resp);

    snprintf(buf, sizeof(buf), "{\"lease\":\"%s\"}", tok);
    r = rf_storage("db.tx_query", "{\"lease\":\"invalid\",\"sql\":\"SELECT 1;\"}");
    check_cond(has_substr(r, "lease_invalid:"), "invalid lease rejected", r);
    rf_storage_free(r);
    snprintf(buf, sizeof(buf), "{\"lease\":\"%s\",\"sql\":\"SELECT 1;\"}", tok);
    r = rf_storage("db.tx_query", buf);
    check_cond(has_substr(r, "lease_timeout:"), "expired read lease query returns lease_timeout", r);
    rf_storage_free(r);
    rf_storage_scope_leave(sr2);

    /* 7. Slow statement inside write lease gets interrupted at lease deadline */
    uint64_t s_slow = rf_storage_scope_enter(700);
    r = rf_storage("db.tx_begin", "{\"mode\":\"write\",\"timeout_ms\":100}");
    check_cond(extract_json_str(r, "lease", tok, sizeof(tok)), "tx_begin slow stmt", r);
    rf_storage_free(r);
    snprintf(buf, sizeof(buf),
             "{\"lease\":\"%s\",\"sql\":\"WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 50000000) SELECT SUM(x) FROM cnt;\",\"timeout_ms\":5000}",
             tok);
    r = rf_storage("db.tx_query", buf);
    check_cond(has_substr(r, "lease_timeout:"), "slow statement clamped to lease deadline returns lease_timeout", r);
    rf_storage_free(r);
    rf_storage_scope_leave(s_slow);

    /* 8. Shutdown with abandoned open write & read leases does not hang */
    uint64_t sab = rf_storage_scope_enter(800);
    r = rf_storage("db.tx_begin", "{\"mode\":\"write\",\"timeout_ms\":250}");
    rf_storage_free(r);
    rf_storage_shutdown();
    rf_storage_scope_leave(sab);
}

typedef struct {
    int id;
    int iters;
    int commits;
    int rollbacks;
    int reads;
} stress_arg;

static void stress_worker(void *arg) {
    stress_arg *a = (stress_arg *)arg;
    for (int i = 0; i < a->iters; i++) {
        uint64_t sid = rf_storage_scope_enter((uint64_t)(1000 + a->id));
        if ((i + a->id) % 3 == 0) {
            /* Interactive read snapshot verifying conservation (a + b == 150) */
            char *r = rf_storage("db.tx_begin", "{\"mode\":\"read\",\"timeout_ms\":2000,\"wait_ms\":4000}");
            char tok[128] = "";
            if (extract_json_str(r, "lease", tok, sizeof(tok))) {
                rf_storage_free(r);
                char q[256];
                snprintf(q, sizeof(q), "{\"lease\":\"%s\",\"sql\":\"SELECT SUM(amt) AS total FROM balances;\"}", tok);
                r = rf_storage("db.tx_query", q);
                check_cond(has_substr(r, "\"total\":150"), "stress read snapshot conservation == 150", r);
                rf_storage_free(r);
                snprintf(q, sizeof(q), "{\"lease\":\"%s\"}", tok);
                r = rf_storage("db.tx_commit", q);
                check_cond(has_substr(r, "\"committed\":true"), "stress read commit", r);
                rf_storage_free(r);
                a->reads++;
            } else {
                check_cond(false, "stress read tx_begin failed", r);
                rf_storage_free(r);
            }
        } else {
            /* Interactive write transfer: read balance -> branch -> commit or rollback */
            char *r = rf_storage("db.tx_begin", "{\"mode\":\"write\",\"timeout_ms\":2000,\"wait_ms\":4000}");
            char tok[128] = "";
            if (extract_json_str(r, "lease", tok, sizeof(tok))) {
                rf_storage_free(r);
                char q[384];
                bool flip = ((i + a->id) % 2 == 0);
                const char *src = flip ? "a" : "b";
                const char *dst = flip ? "b" : "a";
                snprintf(q, sizeof(q), "{\"lease\":\"%s\",\"sql\":\"UPDATE balances SET amt = amt - 1 WHERE id = ?1;\",\"params\":[\"%s\"]}", tok, src);
                r = rf_storage("db.tx_exec", q);
                check_cond(has_substr(r, "\"changes\":1"), "stress debit", r);
                rf_storage_free(r);

                if (i % 4 == 0) {
                    /* Deliberate rollback after partial write */
                    snprintf(q, sizeof(q), "{\"lease\":\"%s\"}", tok);
                    r = rf_storage("db.tx_rollback", q);
                    check_cond(has_substr(r, "\"rolled_back\":true"), "stress rollback", r);
                    rf_storage_free(r);
                    a->rollbacks++;
                } else {
                    snprintf(q, sizeof(q), "{\"lease\":\"%s\",\"sql\":\"UPDATE balances SET amt = amt + 1 WHERE id = ?1;\",\"params\":[\"%s\"]}", tok, dst);
                    r = rf_storage("db.tx_exec", q);
                    check_cond(has_substr(r, "\"changes\":1"), "stress credit", r);
                    rf_storage_free(r);
                    snprintf(q, sizeof(q), "{\"lease\":\"%s\"}", tok);
                    r = rf_storage("db.tx_commit", q);
                    check_cond(has_substr(r, "\"committed\":true"), "stress write commit", r);
                    rf_storage_free(r);
                    a->commits++;
                }
            } else {
                check_cond(false, "stress write tx_begin failed", r);
                rf_storage_free(r);
            }
        }
        rf_storage_scope_leave(sid);
    }
}

static void test_multithreaded_stress(const char *dir) {
    char dbp[512];
    snprintf(dbp, sizeof(dbp), "%s/stress.db", dir);
    set_env_var("ROC_WEB_DB", dbp);
    set_env_var("ROC_WEB_DB_MAX_READERS", "4");
    set_env_var("ROC_WEB_DB_MAX_LEASE_MS", "5000");
    set_env_var("ROC_WEB_DB_WRITE_WAIT_MS", "5000");
    set_env_var("ROC_WEB_DB_READ_WAIT_MS", "5000");

    char *r = rf_storage(
        "db.migrate",
        "{\"migrations\":[{\"version\":1,\"name\":\"stress\",\"checksum\":\"s1\","
        "\"statements\":[\"CREATE TABLE balances(id TEXT PRIMARY KEY, amt INTEGER NOT NULL);\","
        "\"INSERT INTO balances(id, amt) VALUES('a', 100), ('b', 50);\"]}]}");
    check_cond(has_substr(r, "\"ok\":"), "stress migrate", r);
    rf_storage_free(r);

    enum { NTHREADS = 6 };
    uv_thread_t threads[NTHREADS];
    stress_arg args[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) {
        memset(&args[i], 0, sizeof(args[i]));
        args[i].id = i;
        args[i].iters = 25;
        uv_thread_create(&threads[i], stress_worker, &args[i]);
    }
    for (int i = 0; i < NTHREADS; i++) {
        uv_thread_join(&threads[i]);
    }

    r = rf_storage("db.query", "{\"sql\":\"SELECT SUM(amt) AS total FROM balances;\"}");
    check_cond(has_substr(r, "\"total\":150"), "final conservation == 150", r);
    rf_storage_free(r);

    r = rf_storage("db.info", "{}");
    check_cond(has_substr(r, "\"active_write_lease\":false") && has_substr(r, "\"active_read_leases\":0"),
               "zero lingering leases after stress", r);
    rf_storage_free(r);

    rf_storage_shutdown();
}

static void test_memory_db_leases(void) {
    set_env_var("ROC_WEB_DB", ":memory:");
    set_env_var("ROC_WEB_DB_MAX_LEASE_MS", "2000");
    char *r = rf_storage(
        "db.migrate",
        "{\"migrations\":[{\"version\":1,\"name\":\"mem\",\"checksum\":\"m1\","
        "\"statements\":[\"CREATE TABLE kv(k TEXT PRIMARY KEY, v INTEGER NOT NULL);\"]}]}");
    check_cond(has_substr(r, "\"ok\":"), "memory db migrate", r);
    rf_storage_free(r);

    uint64_t s1 = rf_storage_scope_enter(901);
    r = rf_storage("db.tx_begin", "{\"mode\":\"write\"}");
    char tok[128] = "";
    check_cond(extract_json_str(r, "lease", tok, sizeof(tok)), "memory write tx_begin", r);
    rf_storage_free(r);
    char q[256];
    snprintf(q, sizeof(q), "{\"lease\":\"%s\",\"sql\":\"INSERT INTO kv(k,v) VALUES('a', 42);\"}", tok);
    r = rf_storage("db.tx_exec", q);
    check_cond(has_substr(r, "\"changes\":1"), "memory tx_exec", r);
    rf_storage_free(r);
    snprintf(q, sizeof(q), "{\"lease\":\"%s\"}", tok);
    r = rf_storage("db.tx_commit", q);
    check_cond(has_substr(r, "\"committed\":true"), "memory tx_commit", r);
    rf_storage_free(r);
    rf_storage_scope_leave(s1);

    uint64_t s2 = rf_storage_scope_enter(902);
    r = rf_storage("db.tx_begin", "{\"mode\":\"read\"}");
    check_cond(extract_json_str(r, "lease", tok, sizeof(tok)), "memory read tx_begin", r);
    rf_storage_free(r);
    snprintf(q, sizeof(q), "{\"lease\":\"%s\",\"sql\":\"SELECT v FROM kv WHERE k='a';\"}", tok);
    r = rf_storage("db.tx_query", q);
    check_cond(has_substr(r, "\"v\":42"), "memory read tx_query", r);
    rf_storage_free(r);
    snprintf(q, sizeof(q), "{\"lease\":\"%s\",\"sql\":\"INSERT INTO kv(k,v) VALUES('b', 1);\"}", tok);
    r = rf_storage("db.tx_exec", q);
    check_cond(has_substr(r, "lease_readonly:"), "memory read tx_exec denied", r);
    rf_storage_free(r);
    snprintf(q, sizeof(q), "{\"lease\":\"%s\"}", tok);
    r = rf_storage("db.tx_commit", q);
    check_cond(has_substr(r, "\"committed\":true"), "memory read tx_commit", r);
    rf_storage_free(r);
    rf_storage_scope_leave(s2);

    rf_storage_shutdown();
}

static void test_stmt_cache_reuse_policy_eviction_invalidation(const char *dir) {
    char dbp[512], bkp[512];
    snprintf(dbp, sizeof(dbp), "%s/stmt_cache.db", dir);
    snprintf(bkp, sizeof(bkp), "%s/stmt_cache_v1.bak", dir);

    set_env_var("ROC_WEB_DB", dbp);
    set_env_var("ROC_WEB_DB_MAX_READERS", "1");
    set_env_var("ROC_WEB_DB_STMT_CACHE_SIZE", "2");
    set_env_var("ROC_WEB_DB_MAX_LEASE_MS", "2000");

    char *r = rf_storage(
        "db.migrate",
        "{\"migrations\":[{\"version\":1,\"name\":\"sc_v1\",\"checksum\":\"sc1\","
        "\"statements\":[\"CREATE TABLE items(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);\","
        "\"INSERT INTO items(name) VALUES('one'), ('two');\"]}]}");
    check_cond(has_substr(r, "\"ok\":"), "stmt cache migrate v1", r);
    rf_storage_free(r);

    /* Backup v1 for later restore invalidation test */
    char bkreq[640];
    snprintf(bkreq, sizeof(bkreq), "{\"path\":\"%s\",\"verify\":true}", bkp);
    r = rf_storage("db.backup", bkreq);
    check_cond(has_substr(r, "\"ok\":"), "stmt cache backup v1", r);
    rf_storage_free(r);

    /* 1. Repeated query hits cache and resets bindings cleanly */
    r = rf_storage("db.query", "{\"sql\":\"SELECT name FROM items WHERE id = ?1;\",\"params\":[1]}");
    check_cond(has_substr(r, "\"name\":\"one\""), "query id=1 miss", r);
    rf_storage_free(r);

    r = rf_storage("db.query", "{\"sql\":\"SELECT name FROM items WHERE id = ?1;\",\"params\":[2]}");
    check_cond(has_substr(r, "\"name\":\"two\""), "query id=2 hit with fresh binding", r);
    rf_storage_free(r);

    /* Bind error must clear/reset cached statement cleanly without poisoning next hit */
    r = rf_storage("db.query", "{\"sql\":\"SELECT name FROM items WHERE id = ?1;\",\"params\":[1,2]}");
    check_cond(has_substr(r, "\"error\":"), "bind mismatch fails cleanly", r);
    rf_storage_free(r);

    r = rf_storage("db.query", "{\"sql\":\"SELECT name FROM items WHERE id = ?1;\",\"params\":[1]}");
    check_cond(has_substr(r, "\"name\":\"one\""), "query id=1 hit after bind mismatch", r);
    rf_storage_free(r);

    r = rf_storage("db.info", "{}");
    int64_t cap = -1, entries = -1, hits = -1, misses = -1, evictions = -1, invalidations = -1;
    check_cond(extract_json_i64(r, "stmt_cache_capacity", &cap) && cap == 2, "cache capacity == 2", r);
    check_cond(extract_json_i64(r, "stmt_cache_entries", &entries) && entries == 1, "cache entries == 1", r);
    check_cond(extract_json_i64(r, "stmt_cache_hits", &hits) && hits == 3, "cache hits == 3", r);
    check_cond(extract_json_i64(r, "stmt_cache_misses", &misses) && misses == 1, "cache misses == 1", r);
    rf_storage_free(r);

    /* 2. Bounded LRU eviction on reader (cap=2: add 2 more distinct SQLs -> evicts oldest) */
    r = rf_storage("db.query", "{\"sql\":\"SELECT COUNT(*) AS c FROM items;\"}");
    check_cond(has_substr(r, "\"c\":2"), "q2", r);
    rf_storage_free(r);
    r = rf_storage("db.query", "{\"sql\":\"SELECT MAX(id) AS m FROM items;\"}");
    check_cond(has_substr(r, "\"m\":2"), "q3 evicts q1", r);
    rf_storage_free(r);

    r = rf_storage("db.info", "{}");
    check_cond(extract_json_i64(r, "stmt_cache_entries", &entries) && entries == 2, "reader bounded to cap=2", r);
    check_cond(extract_json_i64(r, "stmt_cache_evictions", &evictions) && evictions == 1, "LRU eviction counted", r);
    rf_storage_free(r);

    /* 3. Authorization mode isolation on the SAME connection (g_writer):
     *    DML INSERT cached under RF_AUTH_DML_COMMAND must NEVER be reused by RF_AUTH_READONLY tx_query!
     *    And SELECT under RF_AUTH_DML_COMMAND vs RF_AUTH_READONLY must NOT share cache keys! */
    uint64_t s1 = rf_storage_scope_enter(1100);
    r = rf_storage("db.tx_begin", "{\"mode\":\"write\"}");
    char tok[128] = "";
    check_cond(extract_json_str(r, "lease", tok, sizeof(tok)), "tx_begin policy test", r);
    rf_storage_free(r);

    char qbuf[512];
    snprintf(qbuf, sizeof(qbuf), "{\"lease\":\"%s\",\"sql\":\"INSERT INTO items(name) VALUES(?1);\",\"params\":[\"three\"]}", tok);
    r = rf_storage("db.tx_exec", qbuf);
    check_cond(has_substr(r, "\"changes\":1"), "tx_exec insert caches DML stmt", r);
    rf_storage_free(r);

    /* Same INSERT SQL attempted via tx_query (RF_AUTH_READONLY) on same g_writer MUST be denied! */
    snprintf(qbuf, sizeof(qbuf), "{\"lease\":\"%s\",\"sql\":\"INSERT INTO items(name) VALUES(?1);\",\"params\":[\"evil\"]}", tok);
    r = rf_storage("db.tx_query", qbuf);
    check_cond(has_substr(r, "authorizer_denied:"), "tx_query cannot bypass readonly policy via DML cache entry", r);
    rf_storage_free(r);

    /* Same SELECT SQL run under tx_exec (DML) then tx_query (READONLY) on same g_writer must be distinct misses */
    r = rf_storage("db.info", "{}");
    int64_t hits_before = 0, misses_before = 0;
    extract_json_i64(r, "stmt_cache_hits", &hits_before);
    extract_json_i64(r, "stmt_cache_misses", &misses_before);
    rf_storage_free(r);

    snprintf(qbuf, sizeof(qbuf), "{\"lease\":\"%s\",\"sql\":\"SELECT COUNT(*) AS c FROM items;\"}", tok);
    r = rf_storage("db.tx_exec", qbuf);
    check_cond(has_substr(r, "\"c\":3"), "tx_exec SELECT misses into DML mode", r);
    rf_storage_free(r);

    r = rf_storage("db.tx_query", qbuf);
    check_cond(has_substr(r, "\"c\":3"), "tx_query SELECT misses into READONLY mode", r);
    rf_storage_free(r);

    r = rf_storage("db.info", "{}");
    int64_t hits_after = 0, misses_after = 0;
    extract_json_i64(r, "stmt_cache_hits", &hits_after);
    extract_json_i64(r, "stmt_cache_misses", &misses_after);
    check_cond(hits_after == hits_before, "different auth modes must not produce cross-mode hit", r);
    check_cond(misses_after == misses_before + 2, "each auth mode recorded its own miss", r);
    rf_storage_free(r);

    /* Second tx_query with same SQL IS a hit! */
    r = rf_storage("db.tx_query", qbuf);
    check_cond(has_substr(r, "\"c\":3"), "tx_query repeat hits READONLY entry", r);
    rf_storage_free(r);

    r = rf_storage("db.info", "{}");
    int64_t hits_repeat = 0;
    extract_json_i64(r, "stmt_cache_hits", &hits_repeat);
    check_cond(hits_repeat == hits_after + 1, "tx_query repeat incremented hits", r);
    rf_storage_free(r);

    snprintf(qbuf, sizeof(qbuf), "{\"lease\":\"%s\"}", tok);
    r = rf_storage("db.tx_commit", qbuf);
    check_cond(has_substr(r, "\"committed\":true"), "commit policy tx", r);
    rf_storage_free(r);
    rf_storage_scope_leave(s1);

    /* 4. Schema change via db.migrate invalidates both writer and reader caches */
    r = rf_storage("db.query", "{\"sql\":\"SELECT * FROM items WHERE id = 1;\"}");
    check_cond(has_substr(r, "\"name\":\"one\"") && !has_substr(r, "\"tag\":"), "pre-migrate SELECT *", r);
    rf_storage_free(r);
    r = rf_storage("db.query", "{\"sql\":\"SELECT * FROM items WHERE id = 1;\"}");
    check_cond(has_substr(r, "\"name\":\"one\""), "pre-migrate SELECT * hit", r);
    rf_storage_free(r);

    r = rf_storage("db.info", "{}");
    int64_t inv_before = 0;
    extract_json_i64(r, "stmt_cache_invalidations", &inv_before);
    rf_storage_free(r);

    r = rf_storage(
        "db.migrate",
        "{\"migrations\":[{\"version\":1,\"name\":\"sc_v1\",\"checksum\":\"sc1\","
        "\"statements\":[\"CREATE TABLE items(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);\","
        "\"INSERT INTO items(name) VALUES('one'), ('two');\"]},"
        "{\"version\":2,\"name\":\"sc_v2\",\"checksum\":\"sc2\","
        "\"statements\":[\"ALTER TABLE items ADD COLUMN tag TEXT NOT NULL DEFAULT 'v2';\"]}]}");
    check_cond(has_substr(r, "\"schema_version\":2"), "migrate v2 adds tag column", r);
    rf_storage_free(r);

    /* Same cached SELECT * on pooled reader MUST detect schema change and return new column! */
    r = rf_storage("db.query", "{\"sql\":\"SELECT * FROM items WHERE id = 1;\"}");
    check_cond(has_substr(r, "\"tag\":\"v2\""), "post-migrate SELECT * returns new column", r);
    rf_storage_free(r);

    r = rf_storage("db.info", "{}");
    check_cond(extract_json_i64(r, "stmt_cache_invalidations", &invalidations) && invalidations > inv_before,
               "migrate incremented stmt_cache_invalidations", r);
    inv_before = invalidations;
    rf_storage_free(r);

    /* 5. External out-of-band DDL (simulating native/schema.c) detected via PRAGMA schema_version */
    sqlite3 *ext = NULL;
    check_cond(sqlite3_open(dbp, &ext) == SQLITE_OK, "open external sqlite3 for DDL", dbp);
    if (ext) {
        sqlite3_busy_timeout(ext, 5000);
        int erc = sqlite3_exec(ext, "ALTER TABLE items ADD COLUMN ext_col TEXT NOT NULL DEFAULT 'ext_ok';", NULL, NULL, NULL);
        check_cond(erc == SQLITE_OK, "external ALTER TABLE succeeded", sqlite3_errmsg(ext));
        sqlite3_close(ext);
    }

    r = rf_storage("db.query", "{\"sql\":\"SELECT * FROM items WHERE id = 1;\"}");
    check_cond(has_substr(r, "\"ext_col\":\"ext_ok\""), "external DDL invalidated reader cache and returned ext_col", r);
    rf_storage_free(r);

    r = rf_storage("db.info", "{}");
    check_cond(extract_json_i64(r, "stmt_cache_invalidations", &invalidations) && invalidations > inv_before,
               "external DDL incremented stmt_cache_invalidations", r);
    inv_before = invalidations;
    rf_storage_free(r);

    /* 6. db.restore invalidates writer + reader caches cleanly */
    snprintf(bkreq, sizeof(bkreq), "{\"path\":\"%s\",\"verify\":true,\"rotate_epoch\":true}", bkp);
    r = rf_storage("db.restore", bkreq);
    check_cond(has_substr(r, "\"ok\":"), "restore v1 ok", r);
    rf_storage_free(r);

    r = rf_storage("db.info", "{}");
    check_cond(extract_json_i64(r, "stmt_cache_entries", &entries) && entries == 0, "restore cleared cached entries", r);
    check_cond(extract_json_i64(r, "stmt_cache_invalidations", &invalidations) && invalidations > inv_before,
               "restore incremented invalidations", r);
    rf_storage_free(r);

    r = rf_storage("db.query", "{\"sql\":\"SELECT * FROM items WHERE id = 1;\"}");
    check_cond(has_substr(r, "\"name\":\"one\"") && !has_substr(r, "\"tag\":") && !has_substr(r, "\"ext_col\":"),
               "post-restore SELECT * reflects v1 schema", r);
    rf_storage_free(r);

    rf_storage_shutdown();

    /* 7. ROC_WEB_DB_STMT_CACHE_SIZE=0 disables cache cleanly */
    set_env_var("ROC_WEB_DB_STMT_CACHE_SIZE", "0");
    r = rf_storage("db.query", "{\"sql\":\"SELECT * FROM items WHERE id = 1;\"}");
    check_cond(has_substr(r, "\"name\":\"one\""), "cache disabled q1", r);
    rf_storage_free(r);
    r = rf_storage("db.query", "{\"sql\":\"SELECT * FROM items WHERE id = 1;\"}");
    check_cond(has_substr(r, "\"name\":\"one\""), "cache disabled q2", r);
    rf_storage_free(r);
    r = rf_storage("db.info", "{}");
    check_cond(extract_json_i64(r, "stmt_cache_capacity", &cap) && cap == 0, "disabled capacity == 0", r);
    check_cond(extract_json_i64(r, "stmt_cache_entries", &entries) && entries == 0, "disabled entries == 0", r);
    check_cond(extract_json_i64(r, "stmt_cache_hits", &hits) && hits == 0, "disabled hits == 0", r);
    check_cond(extract_json_i64(r, "stmt_cache_misses", &misses) && misses == 2, "disabled misses == 2", r);
    rf_storage_free(r);
    set_env_var("ROC_WEB_DB_STMT_CACHE_SIZE", NULL);
    rf_storage_shutdown();
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <tmpdir>\n", argv[0]);
        return 2;
    }
    test_synchronous_setting(argv[1]);
    test_leases_core_and_reaping(argv[1]);
    test_multithreaded_stress(argv[1]);
    test_memory_db_leases();
    test_stmt_cache_reuse_policy_eviction_invalidation(argv[1]);

    if (g_failures > 0) {
        fprintf(stderr, "Native C lease tests failed: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("All native C interactive lease tests passed.\n");
    return 0;
}
"""


class LeaseTests(unittest.TestCase):
    work_dir: Path
    fixture_bin: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.work_dir = Path(tempfile.mkdtemp(prefix="rf_leases_"))
        cls.fixture_bin = cls.work_dir / ("lease-fixture.exe" if os.name == "nt" else "lease-fixture")

        # Build the real compiled Roc lease fixture app once for all HTTP E2E tests.
        cmd = [
            sys.executable,
            str(ROOT / "web"),
            "build",
            "--system-libs",
            str(FIXTURE),
            "-o",
            str(cls.fixture_bin),
        ]
        res = subprocess.run(cmd, cwd=str(ROOT), env=build_env(), capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"Failed to compile lease fixture app:\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
            )

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.work_dir, ignore_errors=True)

    def _compile_and_run_c_suite(self, sanitizer_flags: list[str], label: str) -> None:
        c_src = self.work_dir / f"lease_c_test_{label}.c"
        c_src.write_text(NATIVE_C_LEASE_TEST, encoding="utf-8")
        c_bin = self.work_dir / f"lease_c_test_{label}"
        c_tmp = self.work_dir / f"c_tmp_{label}"
        c_tmp.mkdir(exist_ok=True)

        cc = shutil.which("clang") or shutil.which("cc")
        self.assertIsNotNone(cc, "C compiler required for sanitizer test")
        cflags = (
            [
                cc,
                "-std=c11",
                "-O1",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wpedantic",
                "-Wshadow",
                f"-I{ROOT / 'native'}",
            ]
            + sanitizer_flags
            + pkg_flags("libuv", "--cflags")
            + pkg_flags("sqlite3", "--cflags")
            + [str(ROOT / "native" / "storage.c"), str(c_src), "-o", str(c_bin)]
            + pkg_flags("libuv", "--libs")
            + pkg_flags("sqlite3", "--libs")
        )
        if sys.platform.startswith("linux"):
            cflags.extend(["-lpthread", "-ldl", "-lm"])
        comp = subprocess.run(cflags, env=build_env(), capture_output=True, text=True)
        self.assertEqual(comp.returncode, 0, f"Compile ({label}) failed:\n{comp.stderr}")

        run_env = build_env({"ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1"})
        run = subprocess.run([str(c_bin), str(c_tmp)], env=run_env, capture_output=True, text=True, timeout=60)
        self.assertEqual(
            run.returncode,
            0,
            f"Native C test ({label}) failed (rc={run.returncode}):\nstdout:\n{run.stdout}\nstderr:\n{run.stderr}",
        )

    def test_01_native_c_asan_ubsan(self) -> None:
        self._compile_and_run_c_suite(["-fsanitize=address,undefined"], "asan")

    def test_02_native_c_tsan(self) -> None:
        self._compile_and_run_c_suite(["-fsanitize=thread"], "tsan")

    def test_03_cross_compile_four_targets(self) -> None:
        zig = shutil.which("zig")
        self.assertIsNotNone(zig, "zig required for cross-compile check")
        uv_inc = ROOT / ".build" / "vendor" / "libuv" / "include"
        sq_inc = ROOT / ".build" / "vendor" / "sqlite"
        uv_inc_str = (
            str(uv_inc)
            if uv_inc.is_dir()
            else subprocess.check_output(["pkg-config", "--variable=includedir", "libuv"], text=True, env=build_env()).strip()
        )
        sq_inc_str = (
            str(sq_inc)
            if sq_inc.is_dir()
            else subprocess.check_output(["pkg-config", "--variable=includedir", "sqlite3"], text=True, env=build_env()).strip()
        )
        for target in ("aarch64-macos", "x86_64-windows-gnu", "x86_64-linux-musl", "x86_64-linux-gnu"):
            obj = self.work_dir / f"storage_{target}.o"
            res = subprocess.run(
                [
                    zig,
                    "cc",
                    "-target",
                    target,
                    "-c",
                    str(ROOT / "native" / "storage.c"),
                    "-o",
                    str(obj),
                    f"-I{uv_inc_str}",
                    f"-I{sq_inc_str}",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wpedantic",
                    "-Wshadow",
                ],
                env=build_env(),
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"Cross-compile {target} failed:\n{res.stderr}")

    def test_04_compiled_handler_commit_rollback_snapshot_conflict_and_cleanup(self) -> None:
        db_path = self.work_dir / "e2e_main.db"
        token_dir = self.work_dir / "live_tokens"
        token_dir.mkdir()
        proc, port = start_fixture(
            self.fixture_bin,
            db_path,
            extra_env={
                "ROC_WEB_DB_MAX_READERS": "4",
                "ROC_WEB_DB_MAX_LEASE_MS": "3000",
                "ROC_WEB_DB_WRITE_WAIT_MS": "3000",
                "ROC_WEB_DB_READ_WAIT_MS": "3000",
                "LEASE_TOKEN_DIR": str(token_dir),
            },
        )
        try:
            # 1. Commit branching on earlier read inside interactive write transaction
            st, body = http_json(port, "POST", "/transfer?from=alice&to=bob&amount=30&note=ok1")
            self.assertEqual(st, 200, body)
            self.assertEqual(body["status"], "committed")
            self.assertEqual(body["from_balance"], 70)
            self.assertEqual(body["event_count"], 1)
            self.assertGreaterEqual(body["revision"], 1)

            st, state = http_json(port, "GET", "/state")
            self.assertEqual(st, 200)
            accts = {row["id"]: row["balance"] for row in state["accounts"]}
            self.assertEqual(accts, {"alice": 70, "bob": 80})
            notes = [row["note"] for row in state["audits"]]
            self.assertIn("attempt:ok1", notes)

            # 2. Rollback on application error (branching on insufficient balance undoes prior audit insert)
            st, body = http_json(port, "POST", "/transfer?from=alice&to=bob&amount=500&note=overdraft")
            self.assertEqual(st, 409, body)
            self.assertEqual(body["status"], "rejected")
            self.assertEqual(body["reason"], "insufficient_funds")

            st, state = http_json(port, "GET", "/state")
            accts = {row["id"]: row["balance"] for row in state["accounts"]}
            self.assertEqual(accts, {"alice": 70, "bob": 80})
            notes = [row["note"] for row in state["audits"]]
            self.assertNotIn("attempt:overdraft", notes)

            # Explicit write -> read-your-own-writes -> Err rollback
            st, body = http_json(port, "POST", "/rollback-after-write")
            self.assertEqual(st, 200, body)
            self.assertTrue(body["rolled_back"])
            self.assertEqual(body["seen_inside"], 1)
            st, state = http_json(port, "GET", "/state")
            notes = [row["note"] for row in state["audits"]]
            self.assertNotIn("ephemeral_rollback_row", notes)

            # 3. Interactive read transaction snapshot consistency across concurrent commit + readonly denial
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                snap_fut = pool.submit(http_json, port, "GET", "/snapshot?account=alice&hold_ms=350")
                time.sleep(0.08)
                st_w, body_w = http_json(port, "POST", "/transfer?from=alice&to=bob&amount=20&note=mid_snap")
                self.assertEqual(st_w, 200, body_w)
                self.assertEqual(body_w["from_balance"], 50)
                st_s, body_s = snap_fut.result(timeout=5.0)
                self.assertEqual(st_s, 200, body_s)
                self.assertEqual(body_s["mode"], "read")
                self.assertEqual(body_s["first"], 70)
                self.assertEqual(body_s["second"], 70)

            st, body = http_json(port, "GET", "/snapshot?account=alice&try_write=1")
            self.assertEqual(st, 403, body)
            self.assertIn("lease_readonly:", body["error"])

            # 4. Anti-lock-inversion & nested conflict rejection in <50ms
            for outer, inner in (("read", "write"), ("write", "read"), ("write", "exec"), ("read", "exec")):
                t0 = time.monotonic()
                st, body = http_json(port, "POST", f"/nested-conflict?outer={outer}&inner={inner}")
                dt_ms = (time.monotonic() - t0) * 1000.0
                self.assertEqual(st, 409, f"outer={outer} inner={inner}: {body}")
                self.assertIn("lease_conflict:", body["error"])
                self.assertLess(dt_ms, 500.0, f"nested conflict took too long: {dt_ms}ms")

            # 5. Concurrent write conflict & serialization (no double spend)
            st, _ = http_json(port, "POST", "/reset")
            self.assertEqual(st, 200)
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(http_json, port, "POST", "/transfer?from=alice&to=bob&amount=60&hold_ms=180&note=c1")
                f2 = pool.submit(http_json, port, "POST", "/transfer?from=alice&to=bob&amount=60&hold_ms=180&note=c2")
                r1 = f1.result(timeout=5.0)
                r2 = f2.result(timeout=5.0)
            statuses = sorted([r1[0], r2[0]])
            self.assertEqual(statuses, [200, 409], f"Expected one commit & one insufficient_funds: {r1}, {r2}")
            st, state = http_json(port, "GET", "/state")
            accts = {row["id"]: row["balance"] for row in state["accounts"]}
            self.assertEqual(accts, {"alice": 40, "bob": 110})
            self.assertEqual(len(state["audits"]), 1, f"Rolled-back competitor must leave zero audit rows: {state}")

            # Concurrent bounded writer queue wait timeout
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f_hold = pool.submit(http_json, port, "POST", "/transfer?from=alice&to=bob&amount=10&hold_ms=400&note=hold_q")
                time.sleep(0.06)
                st_fast, body_fast = http_json(port, "POST", "/transfer?from=alice&to=bob&amount=10&wait_ms=80&note=timeout_q")
                self.assertEqual(st_fast, 504, body_fast)
                self.assertIn("write_queue_timeout:", body_fast["error"])
                st_hold, body_hold = f_hold.result(timeout=5.0)
                self.assertEqual(st_hold, 200, body_hold)

            # 6. Cross-request ownership isolation against a LIVE active write lease
            tok_file = token_dir / "active.tok"
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                hold_fut = pool.submit(
                    http_json,
                    port,
                    "POST",
                    "/hold-live?hold_ms=500&commit=1&token_file=active.tok",
                )
                live_token = ""
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    if tok_file.exists():
                        content = tok_file.read_text(encoding="utf-8").strip()
                        if len(content) == 64:
                            live_token = content
                            break
                    time.sleep(0.01)
                self.assertEqual(len(live_token), 64, "Expected live lease token file while owner holds lease")

                for op in ("exec", "query", "commit", "rollback"):
                    st_s, body_s = http_json(port, "POST", f"/steal?lease={live_token}&op={op}")
                    self.assertEqual(st_s, 403, f"steal {op} must be rejected: {body_s}")
                    self.assertIn("lease_ownership:", body_s["error"])

                st_h, body_h = hold_fut.result(timeout=5.0)
                self.assertEqual(st_h, 200, body_h)
                self.assertEqual(body_h["status"], "committed")

            st, state = http_json(port, "GET", "/state")
            notes = [row["note"] for row in state["audits"]]
            self.assertIn("held_by_owner", notes)
            self.assertNotIn("stolen", notes)

            # 7. Handler exit cleanup (leaked unclosed write & read leases)
            st, body = http_json(port, "POST", "/leak?mode=write")
            self.assertEqual(st, 200, body)
            self.assertEqual(len(body["leaked_token"]), 64)
            st, info = http_json(port, "GET", "/info")
            self.assertEqual(st, 200, info)
            self.assertFalse(info["active_write_lease"])
            self.assertFalse(info["writer_busy"])
            st, state = http_json(port, "GET", "/state")
            self.assertNotIn("leaked_uncommitted", [row["note"] for row in state["audits"]])

            st, body = http_json(port, "POST", "/leak?mode=read")
            self.assertEqual(st, 200, body)
            st, info = http_json(port, "GET", "/info")
            self.assertEqual(info["active_read_leases"], 0)
            self.assertEqual(info["active_readers"], 0)

            # 8. Mid-request client disconnect cleanup
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
                sock.sendall(
                    b"POST /leak?mode=write&hold_ms=120 HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Length: 0\r\n"
                    b"Connection: close\r\n\r\n"
                )
                time.sleep(0.03)
            time.sleep(0.25)
            st, info = http_json(port, "GET", "/info")
            self.assertFalse(info["active_write_lease"])
            st, state = http_json(port, "GET", "/state")
            self.assertNotIn("leaked_uncommitted", [row["note"] for row in state["audits"]])

            # 9. SSE stream step leak & client disconnect cleanup
            with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sock:
                sock.settimeout(3.0)
                sock.sendall(
                    b"GET /stream-leak HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Accept: text/event-stream\r\n\r\n"
                )
                buf = b""
                while b"data: leaked:" not in buf:
                    chunk = sock.recv(4096)
                    self.assertTrue(chunk, f"SSE stream closed before event: {buf!r}")
                    buf += chunk
            # Immediately after disconnect (and even before), advance() scope guard rolled back the lease
            st, info = http_json(port, "GET", "/info")
            self.assertFalse(info["active_write_lease"])
            st, state = http_json(port, "GET", "/state")
            self.assertNotIn("sse_leaked_uncommitted", [row["note"] for row in state["audits"]])

            # 10. SSE live commit wakeup triggered by db.tx_commit (rf_notify_commit)
            st, info = http_json(port, "GET", "/info")
            after_cursor = f"{info['epoch']}:{info['head_revision']}"
            expected_rev = info["head_revision"] + 1
            expected_id = f"id: {info['epoch']}:{expected_rev}".encode("ascii")
            sse_data: list[bytes] = []
            sse_ready = threading.Event()

            def read_live_sse() -> None:
                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
                    sock.settimeout(2.5)
                    sock.sendall(
                        f"GET /live-events?after={quote(after_cursor, safe=':')} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1\r\n"
                        f"Accept: text/event-stream\r\n\r\n".encode("ascii")
                    )
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        buf += sock.recv(4096)
                    sse_ready.set()
                    deadline_s = time.monotonic() + 2.5
                    while time.monotonic() < deadline_s:
                        if b"event: revision" in buf and expected_id in buf:
                            break
                        try:
                            chunk = sock.recv(4096)
                            if not chunk:
                                break
                            buf += chunk
                        except socket.timeout:
                            break
                    sse_data.append(buf)

            t_sse = threading.Thread(target=read_live_sse, daemon=True)
            t_sse.start()
            self.assertTrue(sse_ready.wait(timeout=3.0), "SSE headers never arrived")
            time.sleep(0.05)
            t_commit = time.monotonic()
            st, body = http_json(port, "POST", "/transfer?from=alice&to=bob&amount=5&note=sse_wake_test")
            self.assertEqual(st, 200, body)
            self.assertEqual(body["revision"], expected_rev)
            t_sse.join(timeout=3.5)
            wake_ms = (time.monotonic() - t_commit) * 1000.0
            self.assertTrue(
                sse_data and b"event: revision" in sse_data[0] and expected_id in sse_data[0],
                f"SSE did not wake on tx_commit (expected {expected_id!r}): {sse_data!r}",
            )
            # Live.revisions! sleeps OnRevision(15000); waking under 1500ms proves rf_notify_commit fired.
            self.assertLess(wake_ms, 1500.0, f"SSE wake took too long ({wake_ms:.1f}ms)")

            # 11. End-to-end prepared statement cache reuse + live schema-change invalidation
            st, info_before = http_json(port, "GET", "/info")
            self.assertEqual(st, 200, info_before)
            self.assertGreater(info_before["stmt_cache_capacity"], 0)
            self.assertGreater(info_before["stmt_cache_entries"], 0)
            self.assertGreater(info_before["stmt_cache_hits"], 0)
            self.assertGreater(info_before["stmt_cache_misses"], 0)

            # Repeated reads & interactive transfers must increase stmt_cache_hits
            hits_0 = info_before["stmt_cache_hits"]
            inv_0 = info_before["stmt_cache_invalidations"]
            for _ in range(3):
                st, _ = http_json(port, "GET", "/state")
                self.assertEqual(st, 200)
            st, info_reuse = http_json(port, "GET", "/info")
            self.assertGreater(info_reuse["stmt_cache_hits"], hits_0, f"Expected cache hits on reuse: {info_reuse}")

            # Perform live schema change on the running DB (simulating out-of-band DDL / migration)
            import sqlite3 as _sqlite3
            conn = _sqlite3.connect(str(db_path), timeout=5.0)
            try:
                conn.execute("ALTER TABLE audit_log ADD COLUMN ddl_tag TEXT NOT NULL DEFAULT 'after_ddl';")
                conn.commit()
            finally:
                conn.close()

            # Existing pooled reader + writer connections must invalidate & reprepare cleanly
            st, _ = http_json(port, "GET", "/state")
            self.assertEqual(st, 200)
            st, tr_body = http_json(port, "POST", "/transfer?from=bob&to=alice&amount=5&note=after_ddl")
            self.assertEqual(st, 200, tr_body)
            st, info_after_ddl = http_json(port, "GET", "/info")
            self.assertGreater(
                info_after_ddl["stmt_cache_invalidations"],
                inv_0,
                f"Expected schema change to invalidate cached statements: {info_after_ddl}",
            )
            hits_post_ddl = info_after_ddl["stmt_cache_hits"]
            st, _ = http_json(port, "GET", "/state")
            self.assertEqual(st, 200)
            st, info_post_reuse = http_json(port, "GET", "/info")
            self.assertGreater(
                info_post_reuse["stmt_cache_hits"],
                hits_post_ddl,
                f"Expected fresh cache hits after post-DDL reprepare: {info_post_reuse}",
            )
        finally:
            rc = stop_fixture(proc, port)
            self.assertEqual(rc, 0)

    def test_05_bounded_lease_timeout_reaps_and_unblocks_waiting_writer(self) -> None:
        db_path = self.work_dir / "e2e_timeout.db"
        proc, port = start_fixture(
            self.fixture_bin,
            db_path,
            extra_env={
                "ROC_WEB_DB_MAX_LEASE_MS": "220",
                "ROC_WEB_DB_WRITE_WAIT_MS": "3000",
                "ROC_WEB_DB_SYNCHRONOUS": "NORMAL",
            },
        )
        try:
            st, info = http_json(port, "GET", "/info")
            self.assertEqual(st, 200)
            self.assertEqual(info["max_lease_ms"], 220)

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                slow_fut = pool.submit(
                    http_json,
                    port,
                    "POST",
                    "/transfer?from=alice&to=bob&amount=10&hold_ms=450&note=slow_expire",
                )
                time.sleep(0.06)
                t_wait_start = time.monotonic()
                wait_fut = pool.submit(
                    http_json,
                    port,
                    "POST",
                    "/transfer?from=alice&to=bob&amount=15&note=after_reap",
                )

                st_w, body_w = wait_fut.result(timeout=5.0)
                wait_ms = (time.monotonic() - t_wait_start) * 1000.0
                self.assertEqual(st_w, 200, body_w)
                self.assertEqual(body_w["status"], "committed")
                self.assertEqual(body_w["from_balance"], 85)
                # Must unblock around lease expiry (220ms), well before slow_fut's 450ms sleep!
                self.assertLess(wait_ms, 420.0, f"Waiting writer did not reap expired lease promptly ({wait_ms:.1f}ms)")

                st_s, body_s = slow_fut.result(timeout=5.0)
                self.assertEqual(st_s, 504, body_s)
                self.assertIn("lease_timeout:", body_s["error"])

            st, state = http_json(port, "GET", "/state")
            accts = {row["id"]: row["balance"] for row in state["accounts"]}
            self.assertEqual(accts, {"alice": 85, "bob": 65})
            notes = [row["note"] for row in state["audits"]]
            self.assertIn("attempt:after_reap", notes)
            self.assertNotIn("attempt:slow_expire", notes)

            st, info = http_json(port, "GET", "/info")
            self.assertFalse(info["active_write_lease"])
            self.assertEqual(info["active_read_leases"], 0)
        finally:
            rc = stop_fixture(proc, port)
            self.assertEqual(rc, 0)

    def test_06_background_job_lease_and_live_disconnect_cancellation(self) -> None:
        db_path = self.work_dir / "e2e_jobs_cancel.db"
        proc, port = start_fixture(
            self.fixture_bin,
            db_path,
            extra_env={
                "LEASE_TEST_JOB": "1",
                "ROC_WEB_DB_MAX_LEASE_MS": "4000",
                "ROC_WEB_DB_WRITE_WAIT_MS": "3000",
            },
        )
        try:
            # 1. Background job tick 1 leaks uncommitted write lease (rolled back by host job scope);
            #    tick 2 verifies zero leaked rows and commits "job_committed_tx" via Db.with_write_transaction!
            deadline = time.monotonic() + 5.0
            notes: list[str] = []
            while time.monotonic() < deadline:
                st, state = http_json(port, "GET", "/state")
                self.assertEqual(st, 200)
                notes = [row["note"] for row in state["audits"]]
                if "job_committed_tx" in notes:
                    break
                time.sleep(0.05)
            self.assertIn("job_committed_tx", notes, f"Background job tx did not commit: {notes}")
            self.assertNotIn("job_leaked_uncommitted", notes)

            st, info = http_json(port, "GET", "/info")
            self.assertFalse(info["active_write_lease"])

            # 2. Live client disconnect cancellation mid-transaction immediately rolls back & unblocks writer
            #    well before the 2500ms hold_ms completes!
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
                sock.sendall(
                    b"POST /transfer?from=alice&to=bob&amount=25&hold_ms=2500&note=disconnect_cancel HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Length: 0\r\n"
                    b"Connection: close\r\n\r\n"
                )
                deadline = time.monotonic() + 2
                while not http_json(port, "GET", "/info")[1]["active_write_lease"]:
                    if time.monotonic() >= deadline: self.fail("Handler never acquired its lease")
                    time.sleep(.01)
                # A reset is a full disconnect. A clean FIN is also the wire
                # representation of SHUT_WR, for which the peer may still read.
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,
                                struct.pack("hh" if os.name=="nt" else "ii",1,0))
            # The off-loop cancellation worker must release the lease immediately.
            t0 = time.monotonic()
            st, body = http_json(port, "POST", "/transfer?from=alice&to=bob&amount=10&note=after_cancel")
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            self.assertEqual(st, 200, body)
            self.assertEqual(body["status"], "committed")
            self.assertEqual(body["from_balance"], 90)
            self.assertLess(
                elapsed_ms,
                1200.0,
                f"Writer did not unblock promptly upon client disconnect cancellation ({elapsed_ms:.1f}ms)",
            )

            st, state = http_json(port, "GET", "/state")
            accts = {row["id"]: row["balance"] for row in state["accounts"]}
            self.assertEqual(accts, {"alice": 90, "bob": 60})
            notes = [row["note"] for row in state["audits"]]
            self.assertIn("attempt:after_cancel", notes)
            self.assertNotIn("attempt:disconnect_cancel", notes)
        finally:
            rc = stop_fixture(proc, port)
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
