app [Context, program] { pf: platform "../../../../platform/main.roc" }

import pf.Db
import pf.Host
import pf.Web
import generated/Queries

Context : {}

program = { init!, respond!, shutdown! }

db_err_kind : Db.DbError -> Str
db_err_kind = |e|
    match e {
        StorageError(_) => "StorageError"
        Conflict(_) => "Conflict"
        RevisionConflict(_) => "RevisionConflict"
        AuthorizerDenied(_) => "AuthorizerDenied"
        Timeout(_) => "Timeout"
        QueueFull(_) => "QueueFull"
        LimitExceeded(_) => "LimitExceeded"
        DecodeError(_) => "DecodeError"
        EncodeError(_) => "EncodeError"
    }

db_err_msg : Db.DbError -> Str
db_err_msg = |e|
    match e {
        StorageError(m) => m
        Conflict(m) => m
        RevisionConflict(m) => m
        AuthorizerDenied(m) => m
        Timeout(m) => m
        QueueFull(m) => m
        LimitExceeded(m) => m
        DecodeError(m) => m
        EncodeError(m) => m
    }

db_err_response : Db.DbError -> Web.Response
db_err_response = |e| {
    status : U16
    status =
        match e {
            DecodeError(_) => 422
            LimitExceeded(_) => 422
            _ => 500
        }
    Web.json(status, Encoding.Json.to_str({ error_kind: db_err_kind(e), message: db_err_msg(e) }))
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
    Str.split_on(qs, "&").fold(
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

query_param_i64 : Str, Str, I64 -> I64
query_param_i64 = |target, key, fallback| {
    raw = query_param(target, key)
    if raw.is_empty() {
        fallback
    } else {
        I64.from_str(raw) ?? fallback
    }
}

format_tier : Queries.AccountTier -> Str
format_tier = |tier|
    match tier {
        Free => "free"
        Pro(p) => "pro:${p.seats.to_str()}"
        Enterprise(e) => "enterprise:${e.org}:${if e.sso "sso" else "nosso"}"
    }

parse_tier : Str -> Queries.AccountTier
parse_tier = |target| {
    raw = query_param(target, "tier")
    if raw == "pro" {
        Pro({ seats: query_param_i64(target, "seats", 5) })
    } else if raw == "enterprise" {
        org = query_param(target, "org")
        sso = query_param(target, "sso") == "1"
        Enterprise({ org: if org.is_empty() "acme" else org, sso })
    } else {
        Free
    }
}

format_target : Queries.DeliveryTarget -> Str
format_target = |t|
    match t {
        Noop => "noop"
        Email(e) => {
            subj = e.subject.with_default("<none>")
            "email:${e.to}:${subj}"
        }
        Webhook(w) => {
            act = if w.active "1" else "0"
            meta =
                match w.meta {
                    Null => "none"
                    Value(m) => "${m.timeout_ms.to_str()}/${if m.verify_tls "tls" else "notls"}"
                }
            "webhook:${w.url}:${w.retries.to_str()}:${act}:${meta}"
        }
    }

parse_target : Str -> Try(Queries.DeliveryTarget, Str)
parse_target = |target| {
    kind = query_param(target, "kind")
    if kind == "noop" {
        Ok(Noop)
    } else if kind == "email" {
        to = query_param(target, "to")
        subj = query_param(target, "subject")
        Ok(Email({
            to: if to.is_empty() "ops@example.com" else to,
            subject: if subj.is_empty() Db.NullStr.Null else Db.NullStr.Value(subj),
        }))
    } else if kind == "webhook" {
        url = query_param(target, "url")
        retries = query_param_i64(target, "retries", 3)
        active = query_param(target, "active") != "0"
        has_meta = query_param(target, "meta") == "1"
        meta =
            if has_meta {
                Value({
                    timeout_ms: query_param_i64(target, "timeout_ms", 2500),
                    verify_tls: query_param(target, "verify_tls") != "0",
                })
            } else {
                Null
            }
        Ok(Webhook({
            url: if url.is_empty() "https://hooks.example.com/v1" else url,
            retries,
            active,
            meta,
        }))
    } else {
        Err("unsupported v1 kind: ${kind}")
    }
}

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
    match Db.migrate!(Queries.migrations) {
        Ok(_) => Ok({})
        Err(e) => Err(InitFailed("${db_err_kind(e)}:${db_err_msg(e)}"))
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
        ("GET", "/health") =>
            Ok(Web.json(200, Encoding.Json.to_str({ version: "v1" })))

        ("POST", "/accounts") => {
            slug = query_param(req.target, "slug")
            tier = parse_tier(req.target)
            match Queries.create_account!({ slug, tier }) {
                Ok(res) =>
                    match res.row {
                        Found(a) =>
                            Ok(Web.json(200, Encoding.Json.to_str({
                                found: Bool.True,
                                id: a.id,
                                slug: a.slug,
                                tier: format_tier(a.tier_json),
                            })))
                        NotFound =>
                            Ok(Web.json(200, Encoding.Json.to_str({ found: Bool.False })))
                    }
                Err(e) => Ok(db_err_response(e))
            }
        }

        ("POST", "/accounts/default") => {
            account_id = query_param_i64(req.target, "account_id", 0)
            raw_nid = query_param(req.target, "notification_id")
            notification_id =
                if raw_nid.is_empty() {
                    Db.NullI64.Null
                } else {
                    Db.NullI64.Value(I64.from_str(raw_nid) ?? 0)
                }
            match Queries.set_account_default!({ account_id, notification_id }) {
                Ok(res) => Ok(Web.json(200, Encoding.Json.to_str({ changes: res.changes })))
                Err(e) => Ok(db_err_response(e))
            }
        }

        ("GET", "/accounts/default") => {
            account_id = query_param_i64(req.target, "account_id", 0)
            match Queries.get_account_with_default!({ account_id: account_id }) {
                Ok(res) =>
                    match res.row {
                        NotFound => Ok(Web.json(404, Encoding.Json.to_str({ found: Bool.False })))
                        Found(row) => {
                            def_str =
                                match row.default_target {
                                    Null => "null"
                                    Value(t) => format_target(t)
                                }
                            Ok(Web.json(200, Encoding.Json.to_str({
                                found: Bool.True,
                                id: row.id,
                                slug: row.slug,
                                tier: format_tier(row.tier_json),
                                default_target: def_str,
                            })))
                        }
                    }
                Err(e) => Ok(db_err_response(e))
            }
        }

        ("POST", "/notifications") => {
            account_id = query_param_i64(req.target, "account_id", 0)
            target =
                match parse_target(req.target) {
                    Ok(t) => t
                    Err(msg) => return Ok(Web.json(400, Encoding.Json.to_str({ error: msg })))
                }
            match Queries.create_notification!({ account_id, target }) {
                Ok(res) =>
                    match res.row {
                        NotFound => Ok(Web.json(200, Encoding.Json.to_str({ found: Bool.False })))
                        Found(row) =>
                            Ok(Web.json(200, Encoding.Json.to_str({
                                found: Bool.True,
                                id: row.id,
                                account_id: row.account_id,
                                target: format_target(row.target),
                            })))
                    }
                Err(e) => Ok(db_err_response(e))
            }
        }

        ("POST", "/notifications/tx-create") => {
            account_id = query_param_i64(req.target, "account_id", 0)
            target =
                match parse_target(req.target) {
                    Ok(t) => t
                    Err(msg) => return Ok(Web.json(400, Encoding.Json.to_str({ error: msg })))
                }
            tx_res = Db.with_write_transaction!(|tx| {
                created = Db.lift_db(
                    Db.tx_exec_returning_one_with!(
                        tx,
                        Queries.stmt_create_notification({ account_id, target }),
                        Queries.decode_create_notification_result,
                    ),
                )?
                match created.row {
                    Found(row) => Ok(row)
                    NotFound => Err(AppErr("not_inserted"))
                }
            })
            match tx_res {
                Ok(out) =>
                    Ok(Web.json(200, Encoding.Json.to_str({
                        committed: Bool.True,
                        id: out.value.id,
                        target: format_target(out.value.target),
                    })))
                Err(DbErr(e)) => Ok(db_err_response(e))
                Err(AppErr(m)) => Ok(Web.json(500, Encoding.Json.to_str({ error: m })))
            }
        }

        ("GET", "/notifications/get") => {
            id = query_param_i64(req.target, "id", 0)
            match Queries.get_notification!({ id: id }) {
                Ok(res) =>
                    match res.row {
                        NotFound => Ok(Web.json(404, Encoding.Json.to_str({ found: Bool.False })))
                        Found(row) =>
                            Ok(Web.json(200, Encoding.Json.to_str({
                                found: Bool.True,
                                id: row.id,
                                account_id: row.account_id,
                                target: format_target(row.target),
                            })))
                    }
                Err(e) => Ok(db_err_response(e))
            }
        }

        ("GET", "/notifications/target") => {
            id = query_param_i64(req.target, "id", 0)
            match Queries.get_target_only!({ id: id }) {
                Ok(res) =>
                    match res.row {
                        NotFound => Ok(Web.json(404, Encoding.Json.to_str({ found: Bool.False })))
                        Found(t) =>
                            Ok(Web.json(200, Encoding.Json.to_str({
                                found: Bool.True,
                                target: format_target(t),
                            })))
                    }
                Err(e) => Ok(db_err_response(e))
            }
        }

        ("GET", "/notifications/list") => {
            account_id = query_param_i64(req.target, "account_id", 0)
            match Queries.list_account_notifications!({ account_id: account_id }) {
                Ok(res) => {
                    items = res.rows.map(|r| { id: r.id, target: format_target(r.target) })
                    Ok(Web.json(200, Encoding.Json.to_str({ row_count: res.row_count, items })))
                }
                Err(e) => Ok(db_err_response(e))
            }
        }

        ("POST", "/notifications/update") => {
            id = query_param_i64(req.target, "id", 0)
            next =
                match parse_target(req.target) {
                    Ok(t) => t
                    Err(msg) => return Ok(Web.json(400, Encoding.Json.to_str({ error: msg })))
                }
            match Queries.update_notification_target!({ id, next }) {
                Ok(res) =>
                    match res.row {
                        NotFound =>
                            Ok(Web.json(200, Encoding.Json.to_str({
                                found: Bool.False,
                                changes: res.changes,
                            })))
                        Found(row) =>
                            Ok(Web.json(200, Encoding.Json.to_str({
                                found: Bool.True,
                                changes: res.changes,
                                id: row.id,
                                target: format_target(row.target),
                            })))
                    }
                Err(e) => Ok(db_err_response(e))
            }
        }

        ("POST", "/notifications/update-account-one") => {
            account_id = query_param_i64(req.target, "account_id", 0)
            target =
                match parse_target(req.target) {
                    Ok(t) => t
                    Err(msg) => return Ok(Web.json(400, Encoding.Json.to_str({ error: msg })))
                }
            match Queries.update_account_notifications_one!({ account_id, target }) {
                Ok(res) =>
                    match res.row {
                        NotFound =>
                            Ok(Web.json(200, Encoding.Json.to_str({
                                found: Bool.False,
                                changes: res.changes,
                            })))
                        Found(row) =>
                            Ok(Web.json(200, Encoding.Json.to_str({
                                found: Bool.True,
                                changes: res.changes,
                                id: row.id,
                                target: format_target(row.target),
                            })))
                    }
                Err(e) => Ok(db_err_response(e))
            }
        }

        ("POST", "/notifications/update-account-capped") => {
            account_id = query_param_i64(req.target, "account_id", 0)
            target =
                match parse_target(req.target) {
                    Ok(t) => t
                    Err(msg) => return Ok(Web.json(400, Encoding.Json.to_str({ error: msg })))
                }
            match Queries.update_account_notifications_capped!({ account_id, target }) {
                Ok(res) => {
                    items = res.rows.map(|r| { id: r.id, target: format_target(r.target) })
                    Ok(Web.json(200, Encoding.Json.to_str({
                        changes: res.changes,
                        items,
                    })))
                }
                Err(e) => Ok(db_err_response(e))
            }
        }

        _ => Ok(Web.text(404, "not found"))
    }
}

shutdown! : Context => {}
shutdown! = |_ctx| Host.log!("sql-unions-v1 shutdown")
