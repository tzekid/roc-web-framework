app [Context, program] { pf: platform "../../../platform/main.roc" }

import pf.Db
import pf.Effects
import pf.Host
import pf.Jobs
import pf.Live
import pf.Schema
import pf.Sse
import pf.Web

Context : {}

program = { init!, respond!, shutdown! }

schema_ddl : Str
schema_ddl =
    "CREATE TABLE accounts (id TEXT PRIMARY KEY, balance INTEGER NOT NULL) STRICT; "
        .concat("CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, note TEXT NOT NULL) STRICT;")

AccountRow : { id : Str, balance : I64 }
AuditRow : { id : I64, note : Str }
CountRow : { total : I64 }

OkAccountOneWire : { ok : { found : Bool, row : AccountRow, cursor : Db.Cursor } }
OkAccountListWire : { ok : { rows : List(AccountRow), row_count : I64, cursor : Db.Cursor } }
OkAuditListWire : { ok : { rows : List(AuditRow), row_count : I64, cursor : Db.Cursor } }
OkCountOneWire : { ok : { found : Bool, row : CountRow, cursor : Db.Cursor } }

decode_account_one : Str -> Try(Db.OneResult(AccountRow), Db.DbError)
decode_account_one = |raw| {
    probe = Db.decode_one_probe(raw)?
    if !probe.found {
        Ok({ row: NotFound, cursor: probe.cursor })
    } else {
        parsed : Try(OkAccountOneWire, [InvalidJson(Str)])
        parsed = Encoding.Json.parse(raw)
        match parsed {
            Ok(env) => Ok({ row: Found(env.ok.row), cursor: env.ok.cursor })
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }
}

decode_account_list : Str -> Try(Db.QueryResult(AccountRow), Db.DbError)
decode_account_list = |raw| {
    parsed : Try(OkAccountListWire, [InvalidJson(Str)])
    parsed = Encoding.Json.parse(raw)
    match parsed {
        Ok(env) => Ok(env.ok)
        Err(InvalidJson(msg)) => Err(DecodeError(msg))
    }
}

decode_audit_list : Str -> Try(Db.QueryResult(AuditRow), Db.DbError)
decode_audit_list = |raw| {
    parsed : Try(OkAuditListWire, [InvalidJson(Str)])
    parsed = Encoding.Json.parse(raw)
    match parsed {
        Ok(env) => Ok(env.ok)
        Err(InvalidJson(msg)) => Err(DecodeError(msg))
    }
}

decode_count_one : Str -> Try(Db.OneResult(CountRow), Db.DbError)
decode_count_one = |raw| {
    probe = Db.decode_one_probe(raw)?
    if !probe.found {
        Ok({ row: NotFound, cursor: probe.cursor })
    } else {
        parsed : Try(OkCountOneWire, [InvalidJson(Str)])
        parsed = Encoding.Json.parse(raw)
        match parsed {
            Ok(env) => Ok({ row: Found(env.ok.row), cursor: env.ok.cursor })
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }
}

db_err_to_str : Db.DbError -> Str
db_err_to_str = |e|
    match e {
        StorageError(m) => "storage_error:${m}"
        Conflict(m) => "conflict:${m}"
        RevisionConflict(m) => "revision_conflict:${m}"
        AuthorizerDenied(m) => "authorizer_denied:${m}"
        Timeout(m) => "timeout:${m}"
        QueueFull(m) => "queue_full:${m}"
        LimitExceeded(m) => "limit_exceeded:${m}"
        DecodeError(m) => "decode_error:${m}"
        EncodeError(m) => "encode_error:${m}"
    }

db_err_status : Db.DbError -> U16
db_err_status = |e|
    match e {
        Conflict(_) => 409
        RevisionConflict(_) => 409
        AuthorizerDenied(_) => 403
        Timeout(_) => 504
        QueueFull(_) => 429
        _ => 500
    }

query_param : Str, Str -> Str
query_param = |target, key| {
    qs =
        match target.split_first("?") {
            Ok({ after, .. }) => after
            Err(NotFound) => ""
        }
    if qs.is_empty() {
        return ""
    }
    prefix = "${key}="
    parts = Str.split_on(qs, "&")
    parts.fold(
        "",
        |acc, part|
            if !acc.is_empty() {
                acc
            } else if part.starts_with(prefix) {
                match part.split_first("=") {
                    Ok({ after, .. }) => after
                    Err(NotFound) => ""
                }
            } else {
                ""
            },
    )
}

query_param_or : Str, Str, Str -> Str
query_param_or = |target, key, fallback| {
    v = query_param(target, key)
    if v.is_empty() fallback else v
}

query_param_i64 : Str, Str, I64 -> I64
query_param_i64 = |target, key, fallback| {
    v = query_param(target, key)
    if v.is_empty() {
        fallback
    } else {
        I64.from_str(v) ?? fallback
    }
}

query_param_u64 : Str, Str, U64 -> U64
query_param_u64 = |target, key, fallback| {
    v = query_param(target, key)
    if v.is_empty() {
        fallback
    } else {
        U64.from_str(v) ?? fallback
    }
}

sleep_if_positive! : U64 => {}
sleep_if_positive! = |ms|
    if ms > 0 {
        _ = Effects.time_sleep!(ms)
        {}
    } else {
        {}
    }

seed_accounts! : () => Try({}, Db.DbError)
seed_accounts! = || {
    _ = Db.command!({
        statements: [
            Db.stmt("DELETE FROM audit_log;", []),
            Db.stmt("INSERT INTO accounts (id, balance) VALUES (:id, :bal) ON CONFLICT(id) DO UPDATE SET balance = excluded.balance;", [("id", Db.Param.Text("alice")), ("bal", Db.Param.Int(100))]),
            Db.stmt("INSERT INTO accounts (id, balance) VALUES (:id, :bal) ON CONFLICT(id) DO UPDATE SET balance = excluded.balance;", [("id", Db.Param.Text("bob")), ("bal", Db.Param.Int(50))]),
        ],
        events: [],
        idempotency: None,
        expected_revision: Db.NullI64.Null,
    })?
    Ok({})
}

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
    Schema.apply!(schema_ddl, "")?
    match seed_accounts!() {
        Ok({}) => {}
        Err(e) => return Err(InitFailed(db_err_to_str(e)))
    }
    run_job =
        match Effects.env_get!("LEASE_TEST_JOB") {
            Ok(Some(v)) => v == "1"
            _ => Bool.False
        }
    if run_job {
        Jobs.repeat!(
            "lease-bg-job",
            25,
            1.U64,
            |tick| {
                if tick == 1 {
                    # Tick 1 deliberately leaks an uncommitted write lease.
                    # Host job scope guard must roll it back on tick exit so tick 2 succeeds.
                    tx =
                        match Db.tx_begin!(Db.tx_write) {
                            Ok(t) => t
                            Err(e) => return Err(db_err_to_str(e))
                        }
                    _ =
                        match Db.tx_exec!(
                            tx,
                            Db.stmt(
                                "INSERT INTO audit_log (note) VALUES (:note);",
                                [("note", Db.Param.Text("job_leaked_uncommitted"))],
                            ),
                        ) {
                            Ok(r) => r
                            Err(e) => return Err(db_err_to_str(e))
                        }
                    Ok(Continue({ state: 2.U64, delay_ms: 25 }))
                } else {
                    # Tick 2 commits via interactive Db.with_write_transaction!
                    res = Db.with_write_transaction!(|tx| {
                        cnt = Db.lift_db(
                            Db.tx_query_one_with!(
                                tx,
                                Db.stmt(
                                    "SELECT COUNT(*) AS total FROM audit_log WHERE note = :note;",
                                    [("note", Db.Param.Text("job_leaked_uncommitted"))],
                                ),
                                decode_count_one,
                            ),
                        )?
                        leaked_seen =
                            match cnt.row {
                                Found(r) => r.total
                                NotFound => -1
                            }
                        if leaked_seen != 0 {
                            return Err(AppErr("leaked_row_persisted"))
                        }
                        _ = Db.lift_db(
                            Db.tx_exec!(
                                tx,
                                Db.stmt(
                                    "INSERT INTO audit_log (note) VALUES (:note);",
                                    [("note", Db.Param.Text("job_committed_tx"))],
                                ),
                            ),
                        )?
                        Ok({})
                    })
                    match res {
                        Ok(_) => Ok(Stop)
                        Err(AppErr(m)) => Err(m)
                        Err(DbErr(e)) => Err(db_err_to_str(e))
                    }
                }
            },
        )?
    }
    Ok({})
}

handle_transfer! : Web.Request => Try(Web.Response, [RequestFailed(Str)])
handle_transfer! = |req| {
    from_id = query_param_or(req.target, "from", "alice")
    to_id = query_param_or(req.target, "to", "bob")
    amount = query_param_i64(req.target, "amount", 10)
    hold_ms = query_param_u64(req.target, "hold_ms", 0)
    timeout_ms = query_param_i64(req.target, "timeout_ms", 0)
    wait_ms = query_param_i64(req.target, "wait_ms", 0)
    note = query_param_or(req.target, "note", "xfer")

    opts : Db.TxOptions
    opts = {
        mode: Write,
        timeout_ms: if timeout_ms > 0 Db.NullI64.Value(timeout_ms) else Db.NullI64.Null,
        wait_ms: if wait_ms > 0 Db.NullI64.Value(wait_ms) else Db.NullI64.Null,
        expected_revision: Db.NullI64.Null,
    }

    res = Db.with_transaction_events!(
        opts,
        |tx| {
            # Write an audit row BEFORE checking balance so rollback must undo it.
            _ = Db.lift_db(
                Db.tx_exec!(
                    tx,
                    Db.stmt(
                        "INSERT INTO audit_log (note) VALUES (:note);",
                        [("note", Db.Param.Text("attempt:${note}"))],
                    ),
                ),
            )?

            from_res = Db.lift_db(
                Db.tx_query_one_with!(
                    tx,
                    Db.stmt(
                        "SELECT id, balance FROM accounts WHERE id = :id;",
                        [("id", Db.Param.Text(from_id))],
                    ),
                    decode_account_one,
                ),
            )?

            from_row =
                match from_res.row {
                    Found(r) => r
                    NotFound => return Err(AppErr("not_found"))
                }

            if from_row.balance < amount {
                return Err(AppErr("insufficient_funds"))
            }

            sleep_if_positive!(hold_ms)

            _ = Db.lift_db(
                Db.tx_exec!(
                    tx,
                    Db.stmt(
                        "UPDATE accounts SET balance = balance - :amt WHERE id = :id;",
                        [("amt", Db.Param.Int(amount)), ("id", Db.Param.Text(from_id))],
                    ),
                ),
            )?

            _ = Db.lift_db(
                Db.tx_exec!(
                    tx,
                    Db.stmt(
                        "UPDATE accounts SET balance = balance + :amt WHERE id = :id;",
                        [("amt", Db.Param.Int(amount)), ("id", Db.Param.Text(to_id))],
                    ),
                ),
            )?

            # Verify read-your-own-writes inside the interactive write transaction.
            after_res = Db.lift_db(
                Db.tx_query_one_with!(
                    tx,
                    Db.stmt(
                        "SELECT id, balance FROM accounts WHERE id = :id;",
                        [("id", Db.Param.Text(from_id))],
                    ),
                    decode_account_one,
                ),
            )?

            new_bal =
                match after_res.row {
                    Found(r) => r.balance
                    NotFound => return Err(AppErr("missing_after_update"))
                }

            payload = Encoding.Json.to_str({ from: from_id, to: to_id, amount, note })
            Ok({
                value: new_bal,
                events: [
                    Db.event({
                        stream: "ledger",
                        type: "transfer",
                        entity_id: Db.NullStr.Value(from_id),
                        payload_json: payload,
                    }),
                ],
            })
        },
    )

    match res {
        Ok(outcome) => {
            body = Encoding.Json.to_str({
                status: "committed",
                from_balance: outcome.value,
                revision: outcome.commit.revision,
                event_count: outcome.commit.events.len(),
            })
            Ok(Web.json(200, body))
        }
        Err(AppErr(reason)) => {
            body = Encoding.Json.to_str({ status: "rejected", reason })
            Ok(Web.json(409, body))
        }
        Err(DbErr(db_err)) => {
            body = Encoding.Json.to_str({ status: "db_error", error: db_err_to_str(db_err) })
            Ok(Web.json(db_err_status(db_err), body))
        }
    }
}

handle_rollback_after_write! : () => Try(Web.Response, [RequestFailed(Str)])
handle_rollback_after_write! = || {
    res = Db.with_write_transaction!(|tx| {
        _ = Db.lift_db(
            Db.tx_exec!(
                tx,
                Db.stmt(
                    "INSERT INTO audit_log (note) VALUES (:note);",
                    [("note", Db.Param.Text("ephemeral_rollback_row"))],
                ),
            ),
        )?

        cnt = Db.lift_db(
            Db.tx_query_one_with!(
                tx,
                Db.stmt(
                    "SELECT COUNT(*) AS total FROM audit_log WHERE note = :note;",
                    [("note", Db.Param.Text("ephemeral_rollback_row"))],
                ),
                decode_count_one,
            ),
        )?

        seen =
            match cnt.row {
                Found(r) => r.total
                NotFound => 0
            }

        Err(AppErr(seen))
    })

    match res {
        Err(AppErr(seen)) => {
            body = Encoding.Json.to_str({ rolled_back: Bool.True, seen_inside: seen })
            Ok(Web.json(200, body))
        }
        Ok(_) => Ok(Web.json(500, "{\"error\":\"unexpected commit\"}"))
        Err(DbErr(e)) => Ok(Web.json(db_err_status(e), Encoding.Json.to_str({ error: db_err_to_str(e) })))
    }
}

handle_snapshot! : Web.Request => Try(Web.Response, [RequestFailed(Str)])
handle_snapshot! = |req| {
    acct = query_param_or(req.target, "account", "alice")
    hold_ms = query_param_u64(req.target, "hold_ms", 0)
    timeout_ms = query_param_i64(req.target, "timeout_ms", 0)
    try_write = query_param_i64(req.target, "try_write", 0)

    opts : Db.TxOptions
    opts = {
        mode: Read,
        timeout_ms: if timeout_ms > 0 Db.NullI64.Value(timeout_ms) else Db.NullI64.Null,
        wait_ms: Db.NullI64.Null,
        expected_revision: Db.NullI64.Null,
    }

    res = Db.with_transaction!(
        opts,
        |tx| {
            first_q = Db.lift_db(
                Db.tx_query_one_with!(
                    tx,
                    Db.stmt(
                        "SELECT id, balance FROM accounts WHERE id = :id;",
                        [("id", Db.Param.Text(acct))],
                    ),
                    decode_account_one,
                ),
            )?
            first_bal =
                match first_q.row {
                    Found(r) => r.balance
                    NotFound => return Err(AppErr("not_found"))
                }

            sleep_if_positive!(hold_ms)

            if try_write != 0 {
                _ = Db.lift_db(
                    Db.tx_exec!(
                        tx,
                        Db.stmt(
                            "INSERT INTO audit_log (note) VALUES (:note);",
                            [("note", Db.Param.Text("should_fail_readonly"))],
                        ),
                    ),
                )?
                {}
            }

            second_q = Db.lift_db(
                Db.tx_query_one_with!(
                    tx,
                    Db.stmt(
                        "SELECT id, balance FROM accounts WHERE id = :id;",
                        [("id", Db.Param.Text(acct))],
                    ),
                    decode_account_one,
                ),
            )?
            second_bal =
                match second_q.row {
                    Found(r) => r.balance
                    NotFound => return Err(AppErr("not_found"))
                }

            Ok({ first: first_bal, second: second_bal })
        },
    )

    match res {
        Ok(outcome) => {
            body = Encoding.Json.to_str({
                first: outcome.value.first,
                second: outcome.value.second,
                revision: outcome.commit.revision,
                mode: outcome.commit.mode,
            })
            Ok(Web.json(200, body))
        }
        Err(AppErr(reason)) => Ok(Web.json(404, Encoding.Json.to_str({ error: reason })))
        Err(DbErr(e)) => Ok(Web.json(db_err_status(e), Encoding.Json.to_str({ error: db_err_to_str(e) })))
    }
}

handle_nested_conflict! : Web.Request => Try(Web.Response, [RequestFailed(Str)])
handle_nested_conflict! = |req| {
    outer = query_param_or(req.target, "outer", "read")
    inner = query_param_or(req.target, "inner", "write")
    outer_opts = if outer == "write" Db.tx_write else Db.tx_read

    res = Db.with_transaction!(
        outer_opts,
        |_tx| {
            inner_res : Try({}, Db.DbError)
            inner_res =
                if inner == "write" {
                    match Db.tx_begin!(Db.tx_write) {
                        Ok(_) => Ok({})
                        Err(e) => Err(e)
                    }
                } else if inner == "read" {
                    match Db.tx_begin!(Db.tx_read) {
                        Ok(_) => Ok({})
                        Err(e) => Err(e)
                    }
                } else {
                    match Db.exec!(Db.stmt("INSERT INTO audit_log (note) VALUES ('nested_bad');", [])) {
                        Ok(_) => Ok({})
                        Err(e) => Err(e)
                    }
                }
            match inner_res {
                Ok({}) => Err(AppErr("unexpectedly_allowed"))
                Err(e) => Err(DbErr(e))
            }
        },
    )

    match res {
        Err(DbErr(e)) => Ok(Web.json(db_err_status(e), Encoding.Json.to_str({ error: db_err_to_str(e) })))
        Err(AppErr(m)) => Ok(Web.json(500, Encoding.Json.to_str({ error: m })))
        Ok(_) => Ok(Web.json(500, "{\"error\":\"unexpected ok\"}"))
    }
}

handle_leak! : Web.Request => Try(Web.Response, [RequestFailed(Str)])
handle_leak! = |req| {
    mode = query_param_or(req.target, "mode", "write")
    hold_ms = query_param_u64(req.target, "hold_ms", 0)
    opts = if mode == "read" Db.tx_read else Db.tx_write

    tx =
        match Db.tx_begin!(opts) {
            Ok(t) => t
            Err(e) => return Ok(Web.json(db_err_status(e), Encoding.Json.to_str({ error: db_err_to_str(e) })))
        }

    if mode != "read" {
        match Db.tx_exec!(
            tx,
            Db.stmt(
                "INSERT INTO audit_log (note) VALUES (:note);",
                [("note", Db.Param.Text("leaked_uncommitted"))],
            ),
        ) {
            Ok(_) => {}
            Err(e) => return Ok(Web.json(db_err_status(e), Encoding.Json.to_str({ error: db_err_to_str(e) })))
        }
    }

    Host.log!("LEASE_TOKEN:${tx.token()}")
    sleep_if_positive!(hold_ms)

    # Deliberately return WITHOUT calling tx_commit! or tx_rollback!
    # The host request-scope defer MUST roll back and release the lease immediately.
    body = Encoding.Json.to_str({ leaked_token: tx.token(), mode })
    Ok(Web.json(200, body))
}

handle_hold_live! : Web.Request => Try(Web.Response, [RequestFailed(Str)])
handle_hold_live! = |req| {
    hold_ms = query_param_u64(req.target, "hold_ms", 400)
    commit_flag = query_param_i64(req.target, "commit", 1)
    token_file = query_param(req.target, "token_file")
    token_root =
        match Effects.env_get!("LEASE_TOKEN_DIR") {
            Ok(Some(dir)) => dir
            _ => query_param(req.target, "token_root")
        }

    res = Db.with_write_transaction!(|tx| {
        if !token_file.is_empty() and !token_root.is_empty() {
            _ = Effects.fs_write_text!({
                root: token_root,
                path: token_file,
                content: tx.token(),
                create_dirs: Bool.True,
                overwrite: Bool.True,
                sync: Bool.False,
                max_bytes: 1024,
            })
            {}
        }

        _ = Db.lift_db(
            Db.tx_exec!(
                tx,
                Db.stmt(
                    "INSERT INTO audit_log (note) VALUES (:note);",
                    [("note", Db.Param.Text("held_by_owner"))],
                ),
            ),
        )?

        sleep_if_positive!(hold_ms)

        if commit_flag == 0 {
            Err(AppErr("owner_rolled_back"))
        } else {
            Ok(tx.token())
        }
    })

    match res {
        Ok(outcome) => Ok(Web.json(200, Encoding.Json.to_str({ status: "committed", token: outcome.value })))
        Err(AppErr(m)) => Ok(Web.json(200, Encoding.Json.to_str({ status: "rolled_back", reason: m })))
        Err(DbErr(e)) => Ok(Web.json(db_err_status(e), Encoding.Json.to_str({ status: "db_error", error: db_err_to_str(e) })))
    }
}

handle_steal! : Web.Request => Try(Web.Response, [RequestFailed(Str)])
handle_steal! = |req| {
    token = query_param(req.target, "lease")
    op = query_param_or(req.target, "op", "exec")
    lease_json = Encoding.Json.to_str(token)

    res =
        if op == "commit" {
            Db.perform_db!("db.tx_commit", "{\"lease\":${lease_json}}")
        } else if op == "query" {
            Db.perform_db!("db.tx_query", "{\"lease\":${lease_json},\"sql\":\"SELECT 1 AS x;\"}")
        } else if op == "rollback" {
            Db.perform_db!("db.tx_rollback", "{\"lease\":${lease_json}}")
        } else {
            Db.perform_db!(
                "db.tx_exec",
                "{\"lease\":${lease_json},\"sql\":\"INSERT INTO audit_log (note) VALUES ('stolen');\"}",
            )
        }

    match res {
        Ok(raw) => Ok(Web.json(500, raw))
        Err(e) => Ok(Web.json(403, Encoding.Json.to_str({ rejected: Bool.True, error: db_err_to_str(e) })))
    }
}

handle_stream_leak! : () => Try(Web.Response, [RequestFailed(Str)])
handle_stream_leak! = || {
    source = Sse.unfold!(
        Bool.False,
        |sent| {
            if !sent {
                tx =
                    match Db.tx_begin!(Db.tx_write) {
                        Ok(t) => t
                        Err(e) => return Err(db_err_to_str(e))
                    }
                _ =
                    match Db.tx_exec!(
                        tx,
                        Db.stmt(
                            "INSERT INTO audit_log (note) VALUES (:note);",
                            [("note", Db.Param.Text("sse_leaked_uncommitted"))],
                        ),
                    ) {
                        Ok(r) => r
                        Err(e) => return Err(db_err_to_str(e))
                    }
                # Return Emit WITHOUT committing/rolling back.
                # EventStream.advance scope guard must roll back immediately.
                Ok(
                    Sse.Step.Emit({
                        event: Sse.Event.data("leaked:${tx.token()}"),
                        state: Bool.True,
                        wake: Sse.Wake.After(5000),
                    }),
                )
            } else {
                Ok(Sse.Step.End)
            }
        },
    )
    Ok(Web.stream(source))
}

handle_state! : () => Try(Web.Response, [RequestFailed(Str)])
handle_state! = || {
    accts =
        match Db.query_with!(Db.stmt("SELECT id, balance FROM accounts ORDER BY id ASC;", []), decode_account_list) {
            Ok(r) => r
            Err(e) => return Ok(Web.json(db_err_status(e), Encoding.Json.to_str({ error: db_err_to_str(e) })))
        }
    audits =
        match Db.query_with!(Db.stmt("SELECT id, note FROM audit_log ORDER BY id ASC;", []), decode_audit_list) {
            Ok(r) => r
            Err(e) => return Ok(Web.json(db_err_status(e), Encoding.Json.to_str({ error: db_err_to_str(e) })))
        }
    body = Encoding.Json.to_str({
        accounts: accts.rows,
        audits: audits.rows,
        revision: accts.cursor.revision,
    })
    Ok(Web.json(200, body))
}

handle_info! : () => Try(Web.Response, [RequestFailed(Str)])
handle_info! = || {
    match Db.info!() {
        Ok(info) => Ok(Web.json(200, Encoding.Json.to_str(info)))
        Err(e) => Ok(Web.json(db_err_status(e), Encoding.Json.to_str({ error: db_err_to_str(e) })))
    }
}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, _ctx| {
    path =
        match req.target.split_first("?") {
            Ok({ before, .. }) => before
            Err(NotFound) => req.target
        }

    match (req.method, path) {
        ("GET", "/ping") => Ok(Web.text(200, "pong"))
        ("GET", "/state") => handle_state!()
        ("GET", "/info") => handle_info!()
        ("POST", "/reset") => {
            match seed_accounts!() {
                Ok({}) => Ok(Web.json(200, "{\"reset\":true}"))
                Err(e) => Ok(Web.json(db_err_status(e), Encoding.Json.to_str({ error: db_err_to_str(e) })))
            }
        }
        ("POST", "/transfer") => handle_transfer!(req)
        ("POST", "/rollback-after-write") => handle_rollback_after_write!()
        ("GET", "/snapshot") => handle_snapshot!(req)
        ("POST", "/nested-conflict") => handle_nested_conflict!(req)
        ("POST", "/leak") => handle_leak!(req)
        ("POST", "/hold-live") => handle_hold_live!(req)
        ("POST", "/steal") => handle_steal!(req)
        ("GET", "/stream-leak") => handle_stream_leak!()
        ("GET", "/live-events") => {
            raw = query_param(req.target, "after")
            cur =
                match raw.split_first(":") {
                    Ok({ before, after }) => { epoch: before, revision: I64.from_str(after) ?? 0 }
                    Err(NotFound) => { epoch: "", revision: 0.I64 }
                }
            Ok(Web.stream(Live.revisions!("ledger", cur, || Bool.True)))
        }
        ("GET", "/stop") => Ok(Web.stop_after!(Web.text(200, "stopping"), 0))
        _ => Ok(Web.text(404, "not found"))
    }
}

shutdown! : Context => {}
shutdown! = |_ctx| Host.log!("lease-fixture shutdown")
