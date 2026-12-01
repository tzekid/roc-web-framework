app [Context, program] { pf: platform "../../platform/main.roc" }

import pf.Web
import pf.Db
import pf.Effects
import pf.Sse
import pf.Host
import generated/Database

Context : { max_batch : U64 }

Cursor : { epoch : Str, revision : I64 }

LogicalEvent : {
	seq : I64,
	metric : Str,
	value : I64,
	ts_ns : I64,
}

IngestRequest : {
	batch_id : Str,
	events : List(LogicalEvent),
}

CommandPayload : {
	id : Str,
	action : Str,
	target : Str,
	value : I64,
}

DurablePayload : {
	kind : Str,
	batch_id : Str,
	count : I64,
	value_sum : I64,
	accepted_ns : I64,
}

WireEvent : {
	revision : I64,
	type : Str,
	created_at : Str,
	payload : DurablePayload,
}

EventsReply : {
	ok : {
		status : Str,
		epoch : Str,
		head_revision : I64,
		min_available_revision : I64,
		has_more : Bool,
		next_cursor : Cursor,
		events : List(WireEvent),
	},
}

SummaryRow : {
	stored_events : I64,
	stored_batches : I64,
	stored_commands : I64,
}

SummaryQuery : {
	ok : {
		rows : List(SummaryRow),
		cursor : Cursor,
	},
}

StreamState : {
	cursor : Cursor,
	ready_sent : Bool,
	replay_on_connect : Bool,
	limit : I64,
}

program = { init!, respond!, shutdown! }

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
	Database.open!()?
	Ok({ max_batch: 1000.U64 })
}

shutdown! : Context => {}
shutdown! = |_ctx| {}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, ctx| {
	path = match req.target.split_first("?") {
		Ok({ before, .. }) => before
		Err(NotFound) => req.target
	}
	response = match (req.method, path) {
		("GET", "/") => console_page!()?
		("GET", "/summary") => summary!()?
		("POST", "/ingest") => ingest!(req, ctx)?
		("POST", "/commands") => command!(req)?
		("GET", "/events") => events_stream!(req)?
		_ => Web.text(404, "Not found")
	}
	Ok(Web.with_header(response, "cache-control", "no-store"))
}

now_unix_ns! : () => Try(I64, [RequestFailed(Str)])
now_unix_ns! = || {
	ts = Effects.time_now!() ? |e| RequestFailed("Clock failed: ${Effects.error_to_str(e)}")
	Ok(ts.unix_nanos)
}

query_summary! : () => Try({ row : SummaryRow, cursor : Cursor }, [RequestFailed(Str)])
query_summary! = || {
	sql = "SELECT (SELECT COUNT(*) FROM analytics_events) AS stored_events, (SELECT COUNT(*) FROM ingest_batches) AS stored_batches, (SELECT COUNT(*) FROM console_commands) AS stored_commands"
	raw = Host.perform!("db.query", Json.to_str({ sql: sql }))
	parsed : Try(SummaryQuery, _)
	parsed = Json.parse(raw)
	res = parsed ? |_| RequestFailed("Summary query failed")
	row = match res.ok.rows.get(0) {
		Ok(r) => r
		Err(_) => { stored_events: 0, stored_batches: 0, stored_commands: 0 }
	}
	Ok({ row, cursor: res.ok.cursor })
}

console_page! : () => Try(Web.Response, [RequestFailed(Str)])
console_page! = || {
	s = query_summary!()?
	cursor = "${s.cursor.epoch}:${s.cursor.revision.to_str()}"
	html = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Analytics console</title></head><body><main><h1>Analytics console</h1><p id=\"cursor\" data-cursor=\"${cursor}\">Revision ${s.cursor.revision.to_str()}</p><p>Events: ${s.row.stored_events.to_str()} | Batches: ${s.row.stored_batches.to_str()} | Commands: ${s.row.stored_commands.to_str()}</p></main></body></html>"
	Ok(Web.html(200, html))
}

summary! : () => Try(Web.Response, [RequestFailed(Str)])
summary! = || {
	s = query_summary!()?
	body = Json.to_str({
		ok: Bool.True,
		cursor: s.cursor,
		stored_events: s.row.stored_events,
		stored_batches: s.row.stored_batches,
		stored_commands: s.row.stored_commands,
	})
	Ok(Web.json(200, body))
}

db_error_response : Db.DbError -> Web.Response
db_error_response = |err| match err {
	Conflict(msg) => Web.json(409, Json.to_str({ ok: Bool.False, error: msg }))
	RevisionConflict(msg) => Web.json(409, Json.to_str({ ok: Bool.False, error: msg }))
	QueueFull(msg) => Web.with_header(Web.json(503, Json.to_str({ ok: Bool.False, error: msg })), "retry-after", "1")
	Timeout(msg) => Web.with_header(Web.json(503, Json.to_str({ ok: Bool.False, error: msg })), "retry-after", "1")
	StorageError(msg) =>
		if msg.starts_with("writer_busy:") {
			Web.with_header(Web.json(503, Json.to_str({ ok: Bool.False, error: msg })), "retry-after", "1")
		} else {
			Web.json(500, Json.to_str({ ok: Bool.False, error: msg }))
		}
	LimitExceeded(msg) => Web.json(413, Json.to_str({ ok: Bool.False, error: msg }))
	AuthorizerDenied(msg) => Web.json(500, Json.to_str({ ok: Bool.False, error: msg }))
	DecodeError(msg) => Web.json(500, Json.to_str({ ok: Bool.False, error: msg }))
	EncodeError(msg) => Web.json(400, Json.to_str({ ok: Bool.False, error: msg }))
}

first_event_created_at : List(Db.StoredEvent) -> Str
first_event_created_at = |events| match events.get(0) {
	Ok(ev) => ev.created_at
	Err(_) => ""
}

ingest! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
ingest! = |req, ctx| {
	body_str = match Str.from_utf8(req.body) {
		Ok(s) => s
		Err(_) => return Ok(Web.json(400, Json.to_str({ ok: Bool.False, error: "Invalid UTF-8 body" })))
	}
	parsed : Try(IngestRequest, _)
	parsed = Json.parse(body_str)
	batch = match parsed {
		Ok(v) => v
		Err(_) => return Ok(Web.json(400, Json.to_str({ ok: Bool.False, error: "Expected JSON batch with batch_id and events" })))
	}
	batch_len = List.len(batch.events)
	if batch.batch_id.is_empty() or batch.batch_id.count_utf8_bytes() > 128 {
		return Ok(Web.json(400, Json.to_str({ ok: Bool.False, error: "Invalid batch_id" })))
	}
	if batch_len == 0 or batch_len > ctx.max_batch {
		return Ok(Web.json(422, Json.to_str({ ok: Bool.False, error: "Batch size must be between 1 and ${ctx.max_batch.to_str()}" })))
	}

	var $value_sum = 0.I64
	for ev in batch.events {
		if ev.metric.is_empty() or ev.metric.count_utf8_bytes() > 64 {
			return Ok(Web.json(422, Json.to_str({ ok: Bool.False, error: "Invalid event metric name" })))
		}
		$value_sum = $value_sum + ev.value
	}
	event_count = batch_len.to_i64_wrap()
	value_sum = $value_sum
	events_json = Json.to_str(batch.events)
	accepted_ns = now_unix_ns!()?

	ev_payload = Json.to_str({
		kind: "batch",
		batch_id: batch.batch_id,
		count: event_count,
		value_sum,
		accepted_ns,
	})

	cmd : Db.CommandRequest
	cmd = {
		statements: [
			Db.stmt(
				"INSERT INTO analytics_events(batch_id, seq, metric, value, event_ts_ns) SELECT :batch_id, CAST(json_extract(j.value, '$.seq') AS INTEGER), CAST(json_extract(j.value, '$.metric') AS TEXT), CAST(json_extract(j.value, '$.value') AS INTEGER), CAST(json_extract(j.value, '$.ts_ns') AS INTEGER) FROM json_each(:events_json) AS j",
				[
					("batch_id", Db.Param.Text(batch.batch_id)),
					("events_json", Db.Param.Text(events_json)),
				],
			),
			Db.stmt(
				"INSERT INTO ingest_batches(batch_id, event_count, value_sum, accepted_ns) VALUES(:batch_id, :event_count, :value_sum, :accepted_ns)",
				[
					("batch_id", Db.Param.Text(batch.batch_id)),
					("event_count", Db.Param.Int(event_count)),
					("value_sum", Db.Param.Int(value_sum)),
					("accepted_ns", Db.Param.Int(accepted_ns)),
				],
			),
		],
		events: [
			Db.event({
				stream: "analytics",
				type: "batch",
				entity_id: Db.NullStr.Value(batch.batch_id),
				payload_json: ev_payload,
			}),
		],
		idempotency: Db.idempotent({ scope: "analytics/ingest", key: batch.batch_id }),
		expected_revision: Db.NullI64.Null,
	}

	match Db.ingest!(cmd) {
		Ok(res) => {
			commit_unix_ns = now_unix_ns!()?
			created_at = first_event_created_at(res.events)
			Ok(Web.json(
				200,
				Json.to_str({
					ok: Bool.True,
					replayed: res.replayed,
					epoch: res.epoch,
					revision: res.revision,
					event_count,
					value_sum,
					accepted_ns,
					commit_unix_ns,
					created_at,
				}),
			))
		}
		Err(e) => Ok(db_error_response(e))
	}
}

command! : Web.Request => Try(Web.Response, [RequestFailed(Str)])
command! = |req| {
	body_str = match Str.from_utf8(req.body) {
		Ok(s) => s
		Err(_) => return Ok(Web.json(400, Json.to_str({ ok: Bool.False, error: "Invalid UTF-8 body" })))
	}
	parsed : Try(CommandPayload, _)
	parsed = Json.parse(body_str)
	item = match parsed {
		Ok(v) => v
		Err(_) => return Ok(Web.json(400, Json.to_str({ ok: Bool.False, error: "Expected JSON command with id, action, target, value" })))
	}
	if item.id.is_empty() or item.id.count_utf8_bytes() > 128 or item.action.is_empty() or item.target.is_empty() {
		return Ok(Web.json(422, Json.to_str({ ok: Bool.False, error: "Invalid command fields" })))
	}

	accepted_ns = now_unix_ns!()?
	ev_payload = Json.to_str({
		kind: "command",
		batch_id: item.id,
		count: 1.I64,
		value_sum: item.value,
		accepted_ns,
	})

	cmd : Db.CommandRequest
	cmd = {
		statements: [
			Db.stmt(
				"INSERT INTO console_commands(id, action, target, value, accepted_ns) VALUES(:id, :action, :target, :value, :accepted_ns)",
				[
					("id", Db.Param.Text(item.id)),
					("action", Db.Param.Text(item.action)),
					("target", Db.Param.Text(item.target)),
					("value", Db.Param.Int(item.value)),
					("accepted_ns", Db.Param.Int(accepted_ns)),
				],
			),
		],
		events: [
			Db.event({
				stream: "analytics",
				type: "command",
				entity_id: Db.NullStr.Value(item.id),
				payload_json: ev_payload,
			}),
		],
		idempotency: Db.idempotent({ scope: "analytics/command", key: item.id }),
		expected_revision: Db.NullI64.Null,
	}

	match Db.command!(cmd) {
		Ok(res) => {
			commit_unix_ns = now_unix_ns!()?
			created_at = first_event_created_at(res.events)
			Ok(Web.json(
				200,
				Json.to_str({
					ok: Bool.True,
					replayed: res.replayed,
					epoch: res.epoch,
					revision: res.revision,
					accepted_ns,
					commit_unix_ns,
					created_at,
				}),
			))
		}
		Err(e) => Ok(db_error_response(e))
	}
}

query_param : Str, Str -> Try(Str, [NotFound])
query_param = |target, key| {
	query = match target.split_first("?") {
		Ok({ after, .. }) => after
		Err(NotFound) => return Err(NotFound)
	}
	prefix = "${key}="
	for pair in query.split_on("&") {
		if pair.starts_with(prefix) {
			return Ok(pair.drop_prefix(prefix))
		}
	}
	Err(NotFound)
}

parse_cursor : Str -> Cursor
parse_cursor = |raw| match raw.split_first(":") {
	Ok({ before, after }) => { epoch: before, revision: I64.from_str(after) ?? 0.I64 }
	Err(NotFound) => { epoch: "", revision: 0.I64 }
}

events_stream! : Web.Request => Try(Web.Response, [RequestFailed(Str)])
events_stream! = |req| {
	raw_cursor = match Web.header(req, "last-event-id") {
		Ok(v) if !v.is_empty() => v
		_ => query_param(req.target, "after") ?? ""
	}
	has_cursor = !raw_cursor.is_empty()
	from_zero = (query_param(req.target, "from") ?? "") == "0"
	limit = match query_param(req.target, "limit") {
		Ok(v) => {
			n = I64.from_str(v) ?? 64.I64
			if n < 1 {
				1.I64
			} else if n > 256 {
				256.I64
			} else {
				n
			}
		}
		Err(_) => 64.I64
	}
	initial : StreamState
	initial = {
		cursor: parse_cursor(raw_cursor),
		ready_sent: Bool.False,
		replay_on_connect: has_cursor or from_zero,
		limit,
	}
	Ok(Web.stream(Sse.unfold!(initial, step_console!)))
}

step_console! : StreamState => Try(Sse.Step(StreamState), [FeedFailed])
step_console! = |state| {
	if !state.ready_sent {
		start_cursor = if state.cursor.epoch.is_empty() {
			info = Db.cursor!() ? |_| FeedFailed
			if state.replay_on_connect {
				{ epoch: info.epoch, revision: 0.I64 }
			} else {
				{ epoch: info.epoch, revision: info.revision }
			}
		} else {
			state.cursor
		}
		id = Sse.event_id("${start_cursor.epoch}:${start_cursor.revision.to_str()}") ? |_| FeedFailed
		data = Json.to_str({
			status: "ready",
			epoch: start_cursor.epoch,
			revision: start_cursor.revision,
		})
		event = Sse.Event.named_with("ready", [data], { id, retry: Sse.retry_after(300) })
		wake = if state.replay_on_connect {
			Sse.Wake.Immediately
		} else {
			Sse.Wake.OnRevision(15000)
		}
		return Ok(Emit({
			event,
			state: { ..state, cursor: start_cursor, ready_sent: Bool.True },
			wake,
		}))
	}

	raw = Host.perform!(
		"db.events",
		Json.to_str({ cursor: state.cursor, stream: "analytics", limit: state.limit }),
	)
	parsed : Try(EventsReply, _)
	parsed = Json.parse(raw)
	reply = parsed ? |_| FeedFailed
	body = reply.ok
	next = body.next_cursor

	if body.status == "gap" {
		id = Sse.event_id("${next.epoch}:${next.revision.to_str()}") ? |_| FeedFailed
		data = Json.to_str({
			status: "gap",
			epoch: body.epoch,
			head_revision: body.head_revision,
			min_available_revision: body.min_available_revision,
			next_revision: next.revision,
		})
		event = Sse.Event.named_with("gap", [data], { id, retry: Sse.retry_after(300) })
		return Ok(Emit({ event, state: { ..state, cursor: next }, wake: OnRevision(15000) }))
	}

	if body.status == "reset" {
		id = Sse.event_id("${next.epoch}:${next.revision.to_str()}") ? |_| FeedFailed
		data = Json.to_str({
			status: "reset",
			epoch: body.epoch,
			head_revision: body.head_revision,
			next_revision: next.revision,
		})
		event = Sse.Event.named_with("reset", [data], { id, retry: Sse.retry_after(300) })
		return Ok(Emit({ event, state: { ..state, cursor: next }, wake: OnRevision(15000) }))
	}

	if body.events.is_empty() {
		return Ok(Wait({ state: { ..state, cursor: next }, wake: OnRevision(15000) }))
	}

	count_u64 = List.len(body.events)
	first_ev = body.events.get(0) ? |_| FeedFailed
	last_ev = body.events.get(count_u64 - 1) ? |_| FeedFailed

	var $ingest_batches = 0.I64
	var $interactive_commands = 0.I64
	var $logical_events = 0.I64
	var $value_sum = 0.I64
	var $revs = List.with_capacity(count_u64)

	for ev in body.events {
		$revs = $revs.append(ev.revision)
		$value_sum = $value_sum + ev.payload.value_sum
		if ev.payload.kind == "batch" {
			$ingest_batches = $ingest_batches + 1
			$logical_events = $logical_events + ev.payload.count
		} else {
			$interactive_commands = $interactive_commands + 1
		}
	}

	id = Sse.event_id("${next.epoch}:${next.revision.to_str()}") ? |_| FeedFailed
	data = Json.to_str({
		status: "ok",
		from_rev: first_ev.revision,
		to_rev: last_ev.revision,
		coalesced: count_u64.to_i64_wrap(),
		ingest_batches: $ingest_batches,
		interactive_commands: $interactive_commands,
		logical_events: $logical_events,
		value_sum: $value_sum,
		first_created_at: first_ev.created_at,
		last_created_at: last_ev.created_at,
		first_accepted_ns: first_ev.payload.accepted_ns,
		last_accepted_ns: last_ev.payload.accepted_ns,
		revs: $revs,
	})
	event = Sse.Event.named_with("update", [data], { id, retry: Sse.retry_after(300) })
	wake = if body.has_more {
		Sse.Wake.Immediately
	} else {
		Sse.Wake.OnRevision(15000)
	}
	Ok(Emit({ event, state: { ..state, cursor: next }, wake }))
}
