import Host

## Durable SQLite storage, migrations, atomic commands, and event cursors.
##
## Every effectful function dispatches to the private platform host bridge
## `Host.perform! : Str, Str => Str` using an operation name prefixed with
## `"db."` and a JSON payload, unwrapping the `{"ok": ...}` / `{"error": ...}`
## response envelope from `native/storage.c`.
Db :: [].{
    DbError : [
        StorageError(Str),
        Conflict(Str),
        RevisionConflict(Str),
        AuthorizerDenied(Str),
        Timeout(Str),
        QueueFull(Str),
        LimitExceeded(Str),
        DecodeError(Str),
        EncodeError(Str),
    ]

    Cursor : {
        epoch : Str,
        revision : I64,
    }

    CursorInfo : {
        epoch : Str,
        revision : I64,
        min_available_revision : I64,
    }

    ## SQLite stores booleans as INTEGER (0/1). `SqlBool` parses both JSON
    ## booleans (`true`/`false`) and SQLite integers (`0`/`1`).
    SqlBool := [False, True].{
        to_bool : SqlBool -> Bool
        to_bool = |b|
            match b {
                True => Bool.True
                False => Bool.False
            }

        from_bool : Bool -> SqlBool
        from_bool = |b| if b SqlBool.True else SqlBool.False

        to_param : SqlBool -> Param
        to_param = |b| Param.Bool(b.to_bool())

        is_eq : SqlBool, SqlBool -> Bool
        is_eq = |a, b| a.to_bool() == b.to_bool()

        parser_for = |enc| |state| {
            match enc.parse_bool(state) {
                Ok(r) => Ok({ value: SqlBool.from_bool(r.value), rest: r.rest })
                Err(_) => {
                    r = enc.parse_i64(state)?
                    Ok({ value: if r.value == 0 SqlBool.False else SqlBool.True, rest: r.rest })
                }
            }
        }
    }

    ## Binary blob encoded as lowercase hex. Wire format in `storage.c` emits
    ## `{"$type":"blob","hex":"...","blob_hex":"..."}` and accepts `{"blob_hex":"..."}`
    ## or `{"$type":"blob","hex":"..."}`.
    Blob : { blob_hex : Str }

    blob_from_hex : Str -> Blob
    blob_from_hex = |hex| { blob_hex: hex }

    NullStr := [Null, Value(Str)].{
        is_null : NullStr -> Bool
        is_null = |v|
            match v {
                Null => Bool.True
                Value(_) => Bool.False
            }

        to_try : NullStr -> Try(Str, [WasNull])
        to_try = |v|
            match v {
                Null => Err(WasNull)
                Value(s) => Ok(s)
            }

        with_default : NullStr, Str -> Str
        with_default = |v, fallback|
            match v {
                Null => fallback
                Value(s) => s
            }

        to_param : NullStr -> Param
        to_param = |v|
            match v {
                Null => Param.Null
                Value(s) => Param.Text(s)
            }

        to_json_param : NullStr -> Param
        to_json_param = |v|
            match v {
                Null => Param.Null
                Value(s) => Param.Json(s)
            }

        is_eq : NullStr, NullStr -> Bool
        is_eq = |a, b|
            match (a, b) {
                (Null, Null) => Bool.True
                (Value(x), Value(y)) => x == y
                _ => Bool.False
            }

        parser_for = |enc| |state| {
            match enc.parse_null(state) {
                Ok(rest) => Ok({ value: NullStr.Null, rest })
                Err(_) => {
                    r = enc.parse_str(state)?
                    Ok({ value: NullStr.Value(r.value), rest: r.rest })
                }
            }
        }
    }

    NullI64 := [Null, Value(I64)].{
        is_null : NullI64 -> Bool
        is_null = |v|
            match v {
                Null => Bool.True
                Value(_) => Bool.False
            }

        to_try : NullI64 -> Try(I64, [WasNull])
        to_try = |v|
            match v {
                Null => Err(WasNull)
                Value(n) => Ok(n)
            }

        with_default : NullI64, I64 -> I64
        with_default = |v, fallback|
            match v {
                Null => fallback
                Value(n) => n
            }

        to_param : NullI64 -> Param
        to_param = |v|
            match v {
                Null => Param.Null
                Value(n) => Param.Int(n)
            }

        is_eq : NullI64, NullI64 -> Bool
        is_eq = |a, b|
            match (a, b) {
                (Null, Null) => Bool.True
                (Value(x), Value(y)) => x == y
                _ => Bool.False
            }

        parser_for = |enc| |state| {
            match enc.parse_null(state) {
                Ok(rest) => Ok({ value: NullI64.Null, rest })
                Err(_) => {
                    r = enc.parse_i64(state)?
                    Ok({ value: NullI64.Value(r.value), rest: r.rest })
                }
            }
        }
    }

    NullF64 := [Null, Value(F64)].{
        is_null : NullF64 -> Bool
        is_null = |v|
            match v {
                Null => Bool.True
                Value(_) => Bool.False
            }

        to_try : NullF64 -> Try(F64, [WasNull])
        to_try = |v|
            match v {
                Null => Err(WasNull)
                Value(x) => Ok(x)
            }

        with_default : NullF64, F64 -> F64
        with_default = |v, fallback|
            match v {
                Null => fallback
                Value(x) => x
            }

        to_param : NullF64 -> Param
        to_param = |v|
            match v {
                Null => Param.Null
                Value(x) => Param.Real(x)
            }

        is_eq : NullF64, NullF64 -> Bool
        is_eq = |a, b|
            match (a, b) {
                (Null, Null) => Bool.True
                (Value(x), Value(y)) => x == y
                _ => Bool.False
            }

        parser_for = |enc| |state| {
            match enc.parse_null(state) {
                Ok(rest) => Ok({ value: NullF64.Null, rest })
                Err(_) => {
                    r = enc.parse_f64(state)?
                    Ok({ value: NullF64.Value(r.value), rest: r.rest })
                }
            }
        }
    }

    NullBool := [Null, Value(Bool)].{
        is_null : NullBool -> Bool
        is_null = |v|
            match v {
                Null => Bool.True
                Value(_) => Bool.False
            }

        to_try : NullBool -> Try(Bool, [WasNull])
        to_try = |v|
            match v {
                Null => Err(WasNull)
                Value(b) => Ok(b)
            }

        with_default : NullBool, Bool -> Bool
        with_default = |v, fallback|
            match v {
                Null => fallback
                Value(b) => b
            }

        to_param : NullBool -> Param
        to_param = |v|
            match v {
                Null => Param.Null
                Value(b) => Param.Bool(b)
            }

        is_eq : NullBool, NullBool -> Bool
        is_eq = |a, b|
            match (a, b) {
                (Null, Null) => Bool.True
                (Value(x), Value(y)) => x == y
                _ => Bool.False
            }

        parser_for = |enc| |state| {
            match enc.parse_null(state) {
                Ok(rest) => Ok({ value: NullBool.Null, rest })
                Err(_) => {
                    match enc.parse_bool(state) {
                        Ok(r) => Ok({ value: NullBool.Value(r.value), rest: r.rest })
                        Err(_) => {
                            r = enc.parse_i64(state)?
                            Ok({ value: NullBool.Value(r.value != 0), rest: r.rest })
                        }
                    }
                }
            }
        }
    }

    NullBlob := [Null, Value(Blob)].{
        is_null : NullBlob -> Bool
        is_null = |v|
            match v {
                Null => Bool.True
                Value(_) => Bool.False
            }

        to_try : NullBlob -> Try(Blob, [WasNull])
        to_try = |v|
            match v {
                Null => Err(WasNull)
                Value(b) => Ok(b)
            }

        to_param : NullBlob -> Param
        to_param = |v|
            match v {
                Null => Param.Null
                Value(b) => Param.Blob(b.blob_hex)
            }

        is_eq : NullBlob, NullBlob -> Bool
        is_eq = |a, b|
            match (a, b) {
                (Null, Null) => Bool.True
                (Value(x), Value(y)) => x.blob_hex == y.blob_hex
                _ => Bool.False
            }

        parser_for = |enc| |state| {
            match enc.parse_null(state) {
                Ok(rest) => Ok({ value: NullBlob.Null, rest })
                Err(_) => {
                    res = (Dict.parser_for(enc))(state)?
                    d : Dict(Str, Str)
                    d = res.value
                    hex = d.get("hex").ok_or(d.get("blob_hex").ok_or(""))
                    Ok({ value: NullBlob.Value({ blob_hex: hex }), rest: res.rest })
                }
            }
        }
    }

    Param := [
        Null,
        Int(I64),
        Real(F64),
        Text(Str),
        Bool(Bool),
        Blob(Str),
        Json(Str),
    ].{
        is_eq : Param, Param -> Bool
        is_eq = |a, b|
            match (a, b) {
                (Null, Null) => Bool.True
                (Int(x), Int(y)) => x == y
                (Real(x), Real(y)) => x == y
                (Text(x), Text(y)) => x == y
                (Bool(x), Bool(y)) => x == y
                (Blob(x), Blob(y)) => x == y
                (Json(x), Json(y)) => x == y
                _ => Bool.False
            }
    }

    Params := [
        Named(Dict(Str, Param)),
        Positional(List(Param)),
    ]

    Statement : {
        sql : Str,
        params : Params,
    }

    EventInput : {
        stream : Str,
        type : Str,
        entity_id : NullStr,
        payload_json : Str,
    }

    StoredEvent : {
        revision : I64,
        epoch : Str,
        stream : Str,
        type : Str,
        entity_id : NullStr,
        payload_json : Str,
        created_at : Str,
    }

    Idempotency : {
        scope : Str,
        key : Str,
        digest : NullStr,
        ttl_seconds : NullI64,
    }

    CommandRequest : {
        statements : List(Statement),
        events : List(EventInput),
        idempotency : [None, Scoped(Idempotency)],
        expected_revision : NullI64,
    }

    StatementResult : {
        changes : I64,
        last_insert_rowid : I64,
    }

    CommandResult : {
        replayed : Bool,
        epoch : Str,
        revision : I64,
        digest : Str,
        results : List(StatementResult),
        events : List(StoredEvent),
    }

    QueryResult(row) : {
        rows : List(row),
        row_count : I64,
        cursor : Cursor,
    }

    OneResult(row) : {
        row : [Found(row), NotFound],
        cursor : Cursor,
    }

    ExecResult : {
        changes : I64,
        last_insert_rowid : I64,
        revision : I64,
        epoch : Str,
        events : List(StoredEvent),
    }

    ExecManyResult(row) : {
        changes : I64,
        last_insert_rowid : I64,
        rows : List(row),
        revision : I64,
        epoch : Str,
        events : List(StoredEvent),
    }

    ExecOneResult(row) : {
        changes : I64,
        last_insert_rowid : I64,
        row : [Found(row), NotFound],
        revision : I64,
        epoch : Str,
        events : List(StoredEvent),
    }

    EventsRequest : {
        cursor : [Start, At(Cursor)],
        stream : NullStr,
        event_type : NullStr,
        limit : I64,
    }

    EventsResponse := [
        Ok({
            epoch : Str,
            head_revision : I64,
            min_available_revision : I64,
            has_more : Bool,
            next_cursor : Cursor,
            events : List(StoredEvent),
        }),
        Gap({
            reason : Str,
            epoch : Str,
            head_revision : I64,
            min_available_revision : I64,
            gap_from : I64,
            gap_to : I64,
            next_cursor : Cursor,
        }),
        Reset({
            reason : Str,
            epoch : Str,
            head_revision : I64,
            min_available_revision : I64,
            next_cursor : Cursor,
        }),
    ]

    PruneEventsRequest : [
        BeforeRevision(I64),
        KeepLast(I64),
    ]

    PruneEventsResult : {
        deleted : I64,
        min_available_revision : I64,
        head_revision : I64,
        epoch : Str,
    }

    MigrationSpec : {
        version : I64,
        name : Str,
        checksum : Str,
        statements : List(Str),
    }

    MigrationRecord : {
        version : I64,
        name : Str,
        checksum : Str,
        applied_at : Str,
    }

    MigrateResult : {
        applied : List(I64),
        already_applied : List(I64),
        schema_version : I64,
        epoch : Str,
    }

    MigrationsResult : {
        schema_version : I64,
        migrations : List(MigrationRecord),
    }

    BackupRequest : {
        path : Str,
        verify : Bool,
    }

    BackupResult : {
        path : Str,
        bytes : I64,
        sha256 : Str,
        epoch : Str,
        head_revision : I64,
        schema_version : I64,
        verified : Bool,
    }

    RestoreRequest : {
        path : Str,
        verify : Bool,
        rotate_epoch : Bool,
    }

    RestoreResult : {
        restored_from : Str,
        previous_epoch : Str,
        epoch : Str,
        head_revision : I64,
        schema_version : I64,
        verified : Bool,
    }

    VerifyResult : {
        integrity : Str,
        foreign_key_violations : List(Str),
    }

    InfoResult : {
        path : Str,
        sqlite_version : Str,
        journal_mode : Str,
        epoch : Str,
        head_revision : I64,
        min_available_revision : I64,
        schema_version : I64,
        max_readers : I64,
        open_readers : I64,
        active_readers : I64,
        reader_waiters : I64,
        max_read_waiters : I64,
        read_wait_ms : I64,
        writer_busy : Bool,
        writer_waiters : I64,
        max_write_waiters : I64,
        write_wait_ms : I64,
        max_lease_ms : I64,
        active_write_lease : Bool,
        active_read_leases : I64,
        stmt_cache_capacity : I64,
        stmt_cache_entries : I64,
        stmt_cache_hits : I64,
        stmt_cache_misses : I64,
        stmt_cache_evictions : I64,
        stmt_cache_invalidations : I64,
        max_stmt_ms : I64,
        max_rows : I64,
        max_result_bytes : I64,
    }

    TxMode : [Read, Write]

    TxOptions : {
        mode : TxMode,
        timeout_ms : NullI64,
        wait_ms : NullI64,
        expected_revision : NullI64,
    }

    Tx := [Tx({
        lease : Str,
        mode : TxMode,
        epoch : Str,
        revision : I64,
        expires_in_ms : I64,
    })].{
        token : Tx -> Str
        token = |Tx(inner)| inner.lease

        mode : Tx -> TxMode
        mode = |Tx(inner)| inner.mode

        epoch : Tx -> Str
        epoch = |Tx(inner)| inner.epoch

        revision : Tx -> I64
        revision = |Tx(inner)| inner.revision

        expires_in_ms : Tx -> I64
        expires_in_ms = |Tx(inner)| inner.expires_in_ms
    }

    TxCommitRequest : {
        events : List(EventInput),
        expected_revision : NullI64,
    }

    TxCommitResult : {
        committed : Bool,
        mode : Str,
        epoch : Str,
        revision : I64,
        events : List(StoredEvent),
    }

    TxRollbackResult : {
        rolled_back : Bool,
        mode : Str,
    }

    TxOutcome(a) : {
        value : a,
        commit : TxCommitResult,
    }

    TxError(app_err) : [
        DbErr(DbError),
        AppErr(app_err),
    ]

    # Internal JSON envelope shapes
    ErrorEnvelope : { error : Str }
    OkEnvelope(a) : { ok : a }
    TxBeginWire : {
        lease : Str,
        mode : Str,
        epoch : Str,
        revision : I64,
        expires_in_ms : I64,
    }
    OneProbeBody : { found : Bool, cursor : Cursor }
    EventsStatusProbe : { status : Str }
    EventsOkWire : {
        epoch : Str,
        head_revision : I64,
        min_available_revision : I64,
        has_more : Bool,
        next_cursor : Cursor,
        events : List(StoredEvent),
    }
    EventsGapWire : {
        reason : Str,
        epoch : Str,
        head_revision : I64,
        min_available_revision : I64,
        gap_from : I64,
        gap_to : I64,
        next_cursor : Cursor,
    }
    EventsResetWire : {
        reason : Str,
        epoch : Str,
        head_revision : I64,
        min_available_revision : I64,
        next_cursor : Cursor,
    }

    # ------------------------------------------------------------------------
    # Builders
    # ------------------------------------------------------------------------

    named : List((Str, Param)) -> Params
    named = |pairs| Params.Named(Dict.from_list(pairs))

    positional : List(Param) -> Params
    positional = |values| Params.Positional(values)

    stmt : Str, List((Str, Param)) -> Statement
    stmt = |sql, pairs| { sql, params: named(pairs) }

    stmt_positional : Str, List(Param) -> Statement
    stmt_positional = |sql, values| { sql, params: positional(values) }

    event : { stream : Str, type : Str, entity_id : NullStr, payload_json : Str } -> EventInput
    event = |e| e

    idempotent : { scope : Str, key : Str } -> [None, Scoped(Idempotency)]
    idempotent = |cfg|
        Scoped({
            scope: cfg.scope,
            key: cfg.key,
            digest: NullStr.Null,
            ttl_seconds: NullI64.Null,
        })

    idempotent_with_digest : { scope : Str, key : Str, digest : Str, ttl_seconds : NullI64 } -> [None, Scoped(Idempotency)]
    idempotent_with_digest = |cfg|
        Scoped({
            scope: cfg.scope,
            key: cfg.key,
            digest: NullStr.Value(cfg.digest),
            ttl_seconds: cfg.ttl_seconds,
        })

    tx_write : TxOptions
    tx_write = {
        mode: Write,
        timeout_ms: NullI64.Null,
        wait_ms: NullI64.Null,
        expected_revision: NullI64.Null,
    }

    tx_read : TxOptions
    tx_read = {
        mode: Read,
        timeout_ms: NullI64.Null,
        wait_ms: NullI64.Null,
        expected_revision: NullI64.Null,
    }

    tx_write_timeout : I64 -> TxOptions
    tx_write_timeout = |ms| {
        mode: Write,
        timeout_ms: NullI64.Value(ms),
        wait_ms: NullI64.Null,
        expected_revision: NullI64.Null,
    }

    tx_read_timeout : I64 -> TxOptions
    tx_read_timeout = |ms| {
        mode: Read,
        timeout_ms: NullI64.Value(ms),
        wait_ms: NullI64.Null,
        expected_revision: NullI64.Null,
    }

    # ------------------------------------------------------------------------
    # Pure JSON Encoding Helpers
    # ------------------------------------------------------------------------

    join_comma : List(Str) -> Str
    join_comma = |items| {
        items.fold(
            "",
            |acc, item| if acc.is_empty() item else "${acc},${item}",
        )
    }

    encode_null_str : NullStr -> Str
    encode_null_str = |v|
        match v {
            Null => "null"
            Value(s) => Encoding.Json.to_str(s)
        }

    encode_null_i64 : NullI64 -> Str
    encode_null_i64 = |v|
        match v {
            Null => "null"
            Value(n) => Encoding.Json.to_str(n)
        }

    encode_param_json : Param -> Try(Str, DbError)
    encode_param_json = |p|
        match p {
            Null => Ok("null")
            Int(n) => Ok(Encoding.Json.to_str(n))
            Real(x) =>
                match Encoding.Json.to_str_try(x) {
                    Ok(s) => Ok(s)
                    Err(Infinity) => Err(EncodeError("non-finite F64 parameter: Infinity"))
                    Err(NegativeInfinity) => Err(EncodeError("non-finite F64 parameter: -Infinity"))
                    Err(NaN) => Err(EncodeError("non-finite F64 parameter: NaN"))
                }
            Text(s) => Ok(Encoding.Json.to_str(s))
            Bool(b) => Ok(Encoding.Json.to_str(b))
            Blob(hex) => {
                hex_json = Encoding.Json.to_str(hex)
                Ok("{\"$type\":\"blob\",\"hex\":${hex_json}}")
            }
            Json(raw) => {
                raw_json = Encoding.Json.to_str(raw)
                Ok("{\"$type\":\"json\",\"value\":${raw_json}}")
            }
        }

    encode_params_json : Params -> Try(Str, DbError)
    encode_params_json = |params|
        match params {
            Positional(items) => {
                init : Try(List(Str), DbError)
                init = Ok([])
                encoded = items.fold(
                    init,
                    |acc, p|
                        match acc {
                            Err(e) => Err(e)
                            Ok(list) =>
                                match encode_param_json(p) {
                                    Ok(s) => Ok(list.append(s))
                                    Err(e) => Err(e)
                                }
                        },
                )?
                Ok("[${join_comma(encoded)}]")
            }
            Named(dict) => {
                entries = dict.to_list()
                init : Try(List(Str), DbError)
                init = Ok([])
                encoded = entries.fold(
                    init,
                    |acc, pair|
                        match acc {
                            Err(e) => Err(e)
                            Ok(list) =>
                                match encode_param_json(pair.1) {
                                    Ok(v_json) => {
                                        k_json = Encoding.Json.to_str(pair.0)
                                        Ok(list.append("${k_json}:${v_json}"))
                                    }
                                    Err(e) => Err(e)
                                }
                        },
                )?
                Ok("{${join_comma(encoded)}}")
            }
        }

    encode_statement_json : Statement -> Try(Str, DbError)
    encode_statement_json = |st| {
        sql_json = Encoding.Json.to_str(st.sql)
        params_json = encode_params_json(st.params)?
        Ok("{\"sql\":${sql_json},\"params\":${params_json}}")
    }

    encode_event_input_json : EventInput -> Str
    encode_event_input_json = |ev| {
        stream_json = Encoding.Json.to_str(ev.stream)
        type_json = Encoding.Json.to_str(ev.type)
        eid_json = encode_null_str(ev.entity_id)
        pj_json = Encoding.Json.to_str(ev.payload_json)
        "{\"stream\":${stream_json},\"type\":${type_json},\"entity_id\":${eid_json},\"payload_json\":${pj_json}}"
    }

    encode_command_json : CommandRequest -> Try(Str, DbError)
    encode_command_json = |req| {
        init : Try(List(Str), DbError)
        init = Ok([])
        stmts = req.statements.fold(
            init,
            |acc, st|
                match acc {
                    Err(e) => Err(e)
                    Ok(list) =>
                        match encode_statement_json(st) {
                            Ok(s) => Ok(list.append(s))
                            Err(e) => Err(e)
                        }
                },
        )?
        events_parts = req.events.map(encode_event_input_json)
        idem_json =
            match req.idempotency {
                None => "null"
                Scoped(cfg) => {
                    s_json = Encoding.Json.to_str(cfg.scope)
                    k_json = Encoding.Json.to_str(cfg.key)
                    d_json = encode_null_str(cfg.digest)
                    t_json = encode_null_i64(cfg.ttl_seconds)
                    "{\"scope\":${s_json},\"key\":${k_json},\"digest\":${d_json},\"ttl_seconds\":${t_json}}"
                }
            }
        exp_rev_json = encode_null_i64(req.expected_revision)
        Ok("{\"statements\":[${join_comma(stmts)}],\"events\":[${join_comma(events_parts)}],\"idempotency\":${idem_json},\"expected_revision\":${exp_rev_json}}")
    }

    encode_events_request_json : EventsRequest -> Str
    encode_events_request_json = |req| {
        cursor_json =
            match req.cursor {
                Start => "null"
                At(c) => {
                    ep_json = Encoding.Json.to_str(c.epoch)
                    rev_json = Encoding.Json.to_str(c.revision)
                    "{\"epoch\":${ep_json},\"revision\":${rev_json}}"
                }
            }
        stream_json = encode_null_str(req.stream)
        type_json = encode_null_str(req.event_type)
        limit_json = Encoding.Json.to_str(req.limit)
        "{\"cursor\":${cursor_json},\"stream\":${stream_json},\"event_type\":${type_json},\"limit\":${limit_json}}"
    }

    encode_migrations_json : List(MigrationSpec) -> Str
    encode_migrations_json = |specs| {
        parts = specs.map(|m| {
            ver_json = Encoding.Json.to_str(m.version)
            name_json = Encoding.Json.to_str(m.name)
            chk_json = Encoding.Json.to_str(m.checksum)
            stmts_json = Encoding.Json.to_str(m.statements)
            "{\"version\":${ver_json},\"name\":${name_json},\"checksum\":${chk_json},\"statements\":${stmts_json}}"
        })
        "{\"migrations\":[${join_comma(parts)}]}"
    }

    encode_tx_begin_json : TxOptions -> Str
    encode_tx_begin_json = |opts| {
        mode_json =
            match opts.mode {
                Read => "\"read\""
                Write => "\"write\""
            }
        timeout_json = encode_null_i64(opts.timeout_ms)
        wait_json = encode_null_i64(opts.wait_ms)
        exp_json = encode_null_i64(opts.expected_revision)
        "{\"mode\":${mode_json},\"timeout_ms\":${timeout_json},\"wait_ms\":${wait_json},\"expected_revision\":${exp_json}}"
    }

    encode_tx_statement_json : Tx, Statement -> Try(Str, DbError)
    encode_tx_statement_json = |tx, st| {
        lease_json = Encoding.Json.to_str(tx.token())
        sql_json = Encoding.Json.to_str(st.sql)
        params_json = encode_params_json(st.params)?
        Ok("{\"lease\":${lease_json},\"sql\":${sql_json},\"params\":${params_json}}")
    }

    encode_tx_commit_json : Tx, TxCommitRequest -> Str
    encode_tx_commit_json = |tx, req| {
        lease_json = Encoding.Json.to_str(tx.token())
        events_parts = req.events.map(encode_event_input_json)
        exp_json = encode_null_i64(req.expected_revision)
        "{\"lease\":${lease_json},\"events\":[${join_comma(events_parts)}],\"expected_revision\":${exp_json}}"
    }

    # ------------------------------------------------------------------------
    # Pure Response Envelope Decoding Helpers
    # ------------------------------------------------------------------------

    classify_error : Str -> DbError
    classify_error = |msg|
        if msg.starts_with("idempotency_conflict:")
            or msg.starts_with("lease_conflict:")
            Conflict(msg)
        else if msg.starts_with("revision_conflict:")
            RevisionConflict(msg)
        else if msg.starts_with("authorizer_denied:")
            or msg.starts_with("lease_readonly:")
            AuthorizerDenied(msg)
        else if msg.starts_with("statement_timeout:")
            or msg.starts_with("read_queue_timeout:")
            or msg.starts_with("write_queue_timeout:")
            or msg.starts_with("lease_timeout:")
            Timeout(msg)
        else if msg.starts_with("read_queue_full:")
            or msg.starts_with("write_queue_full:")
            QueueFull(msg)
        else if msg.starts_with("result_rows_limit:")
            or msg.starts_with("result_bytes_limit:")
            LimitExceeded(msg)
        else
            StorageError(msg)

    check_error_envelope : Str -> Try(Str, DbError)
    check_error_envelope = |raw| {
        parsed : Try(ErrorEnvelope, [InvalidJson(Str)])
        parsed = Encoding.Json.parse(raw)
        match parsed {
            Ok(env) => Err(classify_error(env.error))
            Err(_) => Ok(raw)
        }
    }

    decode_one_probe : Str -> Try(OneProbeBody, DbError)
    decode_one_probe = |raw| {
        parsed : Try(OkEnvelope(OneProbeBody), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    decode_events_response : Str -> Try(EventsResponse, DbError)
    decode_events_response = |raw| {
        ok_raw = check_error_envelope(raw)?
        probe : Try(OkEnvelope(EventsStatusProbe), [InvalidJson(Str)])
        probe = Encoding.Json.parse(ok_raw)
        status =
            match probe {
                Ok(env) => env.ok.status
                Err(InvalidJson(msg)) => return Err(DecodeError(msg))
            }
        if status == "ok" {
            parsed : Try(OkEnvelope(EventsOkWire), [InvalidJson(Str)])
            parsed = Encoding.Json.parse(ok_raw)
            match parsed {
                Ok(env) => Ok(EventsResponse.Ok(env.ok))
                Err(InvalidJson(msg)) => Err(DecodeError(msg))
            }
        } else if status == "gap" {
            parsed : Try(OkEnvelope(EventsGapWire), [InvalidJson(Str)])
            parsed = Encoding.Json.parse(ok_raw)
            match parsed {
                Ok(env) => Ok(EventsResponse.Gap(env.ok))
                Err(InvalidJson(msg)) => Err(DecodeError(msg))
            }
        } else if status == "reset" {
            parsed : Try(OkEnvelope(EventsResetWire), [InvalidJson(Str)])
            parsed = Encoding.Json.parse(ok_raw)
            match parsed {
                Ok(env) => Ok(EventsResponse.Reset(env.ok))
                Err(InvalidJson(msg)) => Err(DecodeError(msg))
            }
        } else {
            Err(DecodeError("unexpected db.events status: ${status}"))
        }
    }

    # ------------------------------------------------------------------------
    # Host Bridge Calls (`Host.perform! : Str, Str => Str`)
    # ------------------------------------------------------------------------

    perform_db! : Str, Str => Try(Str, DbError)
    perform_db! = |operation, payload_json| {
        if !operation.starts_with("db.") {
            return Err(StorageError("storage operation must start with \"db.\": ${operation}"))
        }
        raw = Host.perform!(operation, payload_json)
        check_error_envelope(raw)
    }

    info! : () => Try(InfoResult, DbError)
    info! = || {
        ok_raw = perform_db!("db.info", "{}")?
        parsed : Try(OkEnvelope(InfoResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    ping! : () => Try(InfoResult, DbError)
    ping! = || info!()

    cursor! : () => Try(CursorInfo, DbError)
    cursor! = || {
        ok_raw = perform_db!("db.cursor", "{}")?
        parsed : Try(OkEnvelope(CursorInfo), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    query_raw! : Statement => Try(Str, DbError)
    query_raw! = |statement| {
        req_json = encode_statement_json(statement)?
        perform_db!("db.query", req_json)
    }

    query_with! : Statement, (Str -> Try(QueryResult(row), DbError)) => Try(QueryResult(row), DbError)
    query_with! = |statement, decode| {
        ok_raw = query_raw!(statement)?
        decode(ok_raw)
    }

    query_one_raw! : Statement => Try(Str, DbError)
    query_one_raw! = |statement| {
        req_json = encode_statement_json(statement)?
        perform_db!("db.query_one", req_json)
    }

    query_one_with! : Statement, (Str -> Try(OneResult(row), DbError)) => Try(OneResult(row), DbError)
    query_one_with! = |statement, decode| {
        ok_raw = query_one_raw!(statement)?
        decode(ok_raw)
    }

    exec_raw! : Statement => Try(Str, DbError)
    exec_raw! = |statement| {
        req_json = encode_statement_json(statement)?
        perform_db!("db.exec", req_json)
    }

    exec! : Statement => Try(ExecResult, DbError)
    exec! = |statement| {
        ok_raw = exec_raw!(statement)?
        parsed : Try(OkEnvelope(ExecResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    exec_with_event! : Statement, EventInput => Try(ExecResult, DbError)
    exec_with_event! = |statement, ev| {
        sql_json = Encoding.Json.to_str(statement.sql)
        params_json = encode_params_json(statement.params)?
        ev_json = encode_event_input_json(ev)
        req_json = "{\"sql\":${sql_json},\"params\":${params_json},\"event\":${ev_json}}"
        ok_raw = perform_db!("db.exec", req_json)?
        parsed : Try(OkEnvelope(ExecResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    exec_returning_with! : Statement, (Str -> Try(ExecManyResult(row), DbError)) => Try(ExecManyResult(row), DbError)
    exec_returning_with! = |statement, decode| {
        ok_raw = exec_raw!(statement)?
        decode(ok_raw)
    }

    exec_returning_one_with! : Statement, (Str -> Try(ExecOneResult(row), DbError)) => Try(ExecOneResult(row), DbError)
    exec_returning_one_with! = |statement, decode| {
        ok_raw = exec_raw!(statement)?
        decode(ok_raw)
    }

    command! : CommandRequest => Try(CommandResult, DbError)
    command! = |req| run_command!("db.command", req)

    ## Submit a background ingest command to the bounded, lower-priority writer lane.
    ingest! : CommandRequest => Try(CommandResult, DbError)
    ingest! = |req| run_command!("db.ingest", req)

    run_command! : Str, CommandRequest => Try(CommandResult, DbError)
    run_command! = |operation, req| {
        req_json = encode_command_json(req)?
        ok_raw = perform_db!(operation, req_json)?
        parsed : Try(OkEnvelope(CommandResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    events! : EventsRequest => Try(EventsResponse, DbError)
    events! = |req| {
        req_json = encode_events_request_json(req)
        raw = Host.perform!("db.events", req_json)
        decode_events_response(raw)
    }

    prune_events! : PruneEventsRequest => Try(PruneEventsResult, DbError)
    prune_events! = |req| {
        req_json =
            match req {
                BeforeRevision(rev) => "{\"before_revision\":${Encoding.Json.to_str(rev)}}"
                KeepLast(n) => "{\"keep_last\":${Encoding.Json.to_str(n)}}"
            }
        ok_raw = perform_db!("db.prune_events", req_json)?
        parsed : Try(OkEnvelope(PruneEventsResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    migrate! : List(MigrationSpec) => Try(MigrateResult, DbError)
    migrate! = |specs| {
        req_json = encode_migrations_json(specs)
        ok_raw = perform_db!("db.migrate", req_json)?
        parsed : Try(OkEnvelope(MigrateResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    migrations! : () => Try(MigrationsResult, DbError)
    migrations! = || {
        ok_raw = perform_db!("db.migrations", "{}")?
        parsed : Try(OkEnvelope(MigrationsResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    backup! : BackupRequest => Try(BackupResult, DbError)
    backup! = |req| {
        req_json = Encoding.Json.to_str(req)
        ok_raw = perform_db!("db.backup", req_json)?
        parsed : Try(OkEnvelope(BackupResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    restore! : RestoreRequest => Try(RestoreResult, DbError)
    restore! = |req| {
        req_json = Encoding.Json.to_str(req)
        ok_raw = perform_db!("db.restore", req_json)?
        parsed : Try(OkEnvelope(RestoreResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    verify! : () => Try(VerifyResult, DbError)
    verify! = || {
        ok_raw = perform_db!("db.verify", "{}")?
        parsed : Try(OkEnvelope(VerifyResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    # ------------------------------------------------------------------------
    # Request-Scoped Interactive Read & Write Transaction Leases
    # ------------------------------------------------------------------------

    ## Lift a `Try(a, DbError)` into `Try(a, TxError(app_err))` for ergonomic `?`
    ## propagation inside `with_transaction!` callbacks.
    lift_db : Try(a, DbError) -> Try(a, TxError(app_err))
    lift_db = |res|
        match res {
            Ok(v) => Ok(v)
            Err(e) => Err(DbErr(e))
        }

    tx_begin! : TxOptions => Try(Tx, DbError)
    tx_begin! = |opts| {
        req_json = encode_tx_begin_json(opts)
        ok_raw = perform_db!("db.tx_begin", req_json)?
        parsed : Try(OkEnvelope(TxBeginWire), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => {
                wire = env.ok
                mode =
                    if wire.mode == "read"
                        Read
                    else
                        Write
                Ok(Tx.Tx({
                    lease: wire.lease,
                    mode,
                    epoch: wire.epoch,
                    revision: wire.revision,
                    expires_in_ms: wire.expires_in_ms,
                }))
            }
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    tx_query_raw! : Tx, Statement => Try(Str, DbError)
    tx_query_raw! = |tx, statement| {
        req_json = encode_tx_statement_json(tx, statement)?
        perform_db!("db.tx_query", req_json)
    }

    tx_query_with! : Tx, Statement, (Str -> Try(QueryResult(row), DbError)) => Try(QueryResult(row), DbError)
    tx_query_with! = |tx, statement, decode| {
        ok_raw = tx_query_raw!(tx, statement)?
        decode(ok_raw)
    }

    tx_query_one_raw! : Tx, Statement => Try(Str, DbError)
    tx_query_one_raw! = |tx, statement| {
        req_json = encode_tx_statement_json(tx, statement)?
        perform_db!("db.tx_query_one", req_json)
    }

    tx_query_one_with! : Tx, Statement, (Str -> Try(OneResult(row), DbError)) => Try(OneResult(row), DbError)
    tx_query_one_with! = |tx, statement, decode| {
        ok_raw = tx_query_one_raw!(tx, statement)?
        decode(ok_raw)
    }

    tx_exec_raw! : Tx, Statement => Try(Str, DbError)
    tx_exec_raw! = |tx, statement| {
        req_json = encode_tx_statement_json(tx, statement)?
        perform_db!("db.tx_exec", req_json)
    }

    tx_exec! : Tx, Statement => Try(ExecResult, DbError)
    tx_exec! = |tx, statement| {
        ok_raw = tx_exec_raw!(tx, statement)?
        parsed : Try(OkEnvelope(ExecResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    tx_exec_with_event! : Tx, Statement, EventInput => Try(ExecResult, DbError)
    tx_exec_with_event! = |tx, statement, ev| {
        lease_json = Encoding.Json.to_str(tx.token())
        sql_json = Encoding.Json.to_str(statement.sql)
        params_json = encode_params_json(statement.params)?
        ev_json = encode_event_input_json(ev)
        req_json = "{\"lease\":${lease_json},\"sql\":${sql_json},\"params\":${params_json},\"event\":${ev_json}}"
        ok_raw = perform_db!("db.tx_exec", req_json)?
        parsed : Try(OkEnvelope(ExecResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    tx_exec_returning_with! : Tx, Statement, (Str -> Try(ExecManyResult(row), DbError)) => Try(ExecManyResult(row), DbError)
    tx_exec_returning_with! = |tx, statement, decode| {
        ok_raw = tx_exec_raw!(tx, statement)?
        decode(ok_raw)
    }

    tx_exec_returning_one_with! : Tx, Statement, (Str -> Try(ExecOneResult(row), DbError)) => Try(ExecOneResult(row), DbError)
    tx_exec_returning_one_with! = |tx, statement, decode| {
        ok_raw = tx_exec_raw!(tx, statement)?
        decode(ok_raw)
    }

    tx_commit! : Tx => Try(TxCommitResult, DbError)
    tx_commit! = |tx| {
        lease_json = Encoding.Json.to_str(tx.token())
        ok_raw = perform_db!("db.tx_commit", "{\"lease\":${lease_json}}")?
        parsed : Try(OkEnvelope(TxCommitResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    tx_commit_with! : Tx, TxCommitRequest => Try(TxCommitResult, DbError)
    tx_commit_with! = |tx, req| {
        req_json = encode_tx_commit_json(tx, req)
        ok_raw = perform_db!("db.tx_commit", req_json)?
        parsed : Try(OkEnvelope(TxCommitResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    tx_rollback! : Tx => Try(TxRollbackResult, DbError)
    tx_rollback! = |tx| {
        lease_json = Encoding.Json.to_str(tx.token())
        ok_raw = perform_db!("db.tx_rollback", "{\"lease\":${lease_json}}")?
        parsed : Try(OkEnvelope(TxRollbackResult), [InvalidJson(Str)])
        parsed = Encoding.Json.parse(ok_raw)
        match parsed {
            Ok(env) => Ok(env.ok)
            Err(InvalidJson(msg)) => Err(DecodeError(msg))
        }
    }

    ## Execute a multi-step interactive read or write transaction with a bounded
    ## lease. Commits automatically when the callback returns `Ok`, and rolls
    ## back automatically when the callback returns `Err`.
    with_transaction! : TxOptions, (Tx => Try(a, TxError(app_err))) => Try(TxOutcome(a), TxError(app_err))
    with_transaction! = |opts, run!| {
        tx =
            match tx_begin!(opts) {
                Ok(t) => t
                Err(e) => return Err(DbErr(e))
            }
        match run!(tx) {
            Ok(val) =>
                match tx_commit!(tx) {
                    Ok(commit) => Ok({ value: val, commit })
                    Err(e) => Err(DbErr(e))
                }
            Err(err) => {
                _ = tx_rollback!(tx)
                Err(err)
            }
        }
    }

    ## Like `with_transaction!`, but allows the callback to return commit-time
    ## events to append atomically in the same transaction before `COMMIT`.
    with_transaction_events! : TxOptions, (Tx => Try({ value : a, events : List(EventInput) }, TxError(app_err))) => Try(TxOutcome(a), TxError(app_err))
    with_transaction_events! = |opts, run!| {
        tx =
            match tx_begin!(opts) {
                Ok(t) => t
                Err(e) => return Err(DbErr(e))
            }
        match run!(tx) {
            Ok(out) =>
                match tx_commit_with!(tx, { events: out.events, expected_revision: NullI64.Null }) {
                    Ok(commit) => Ok({ value: out.value, commit })
                    Err(e) => Err(DbErr(e))
                }
            Err(err) => {
                _ = tx_rollback!(tx)
                Err(err)
            }
        }
    }

    ## Convenience wrapper for an interactive write transaction with default bounds.
    with_write_transaction! : (Tx => Try(a, TxError(app_err))) => Try(TxOutcome(a), TxError(app_err))
    with_write_transaction! = |run!| with_transaction!(tx_write, run!)

    ## Convenience wrapper for an interactive snapshot-isolated read transaction.
    with_read_transaction! : (Tx => Try(a, TxError(app_err))) => Try(TxOutcome(a), TxError(app_err))
    with_read_transaction! = |run!| with_transaction!(tx_read, run!)
}
