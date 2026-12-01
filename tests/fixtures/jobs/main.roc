app [Context, program] { pf: platform "../../../platform/main.roc" }
import pf.Web
import pf.Host
import pf.Jobs
import pf.Live
import pf.Schema
import pf.Effects

Context : { mode : Str }

EnvToken : { ok : { found : Bool, value : Str } }

CountResult : { ok : { rows : List({ total : I64 }) } }

program = { init!, respond!, shutdown! }

schema_ddl : Str
schema_ddl = "CREATE TABLE attempts(id INTEGER PRIMARY KEY AUTOINCREMENT, note TEXT NOT NULL) STRICT;"

env_or! : Str, Str => Str
env_or! = |name, fallback| {
	raw = Host.perform!("env.get", Json.to_str({ name: name }))
	decoded : Try(EnvToken, _)
	decoded = Json.parse(raw)
	match decoded {
		Ok(v) if v.ok.found and !v.ok.value.is_empty() => v.ok.value
		_ => fallback
	}
}

register_many! : U32, U32 => Try({}, [InitFailed(Str)])
register_many! = |index, total| {
	if index >= total {
		Ok({})
	} else {
		Jobs.every!("job-${index.to_str()}", 50, || Ok({}))?
		register_many!(index + 1, total)
	}
}

long_error_message : Str
long_error_message = {
	chunk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	"boom\nwith\rcontrol "
		.concat(chunk)
		.concat(chunk)
		.concat(chunk)
		.concat(chunk)
		.concat(chunk)
		.concat(chunk)
		.concat(chunk)
		.concat(chunk)
		.concat(chunk)
		.concat(chunk)
}

attempt_count! : () => Try(I64, [CountFailed])
attempt_count! = || {
	raw = Host.perform!("db.query", Json.to_str({ sql: "SELECT COUNT(*) AS total FROM attempts" }))
	decoded : Try(CountResult, _)
	decoded = Json.parse(raw)
	parsed = decoded ? |_| CountFailed
	match parsed.ok.rows {
		[row] => Ok(row.total)
		_ => Err(CountFailed)
	}
}

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
	mode = env_or!("JOBS_MODE", "publish")
	match mode {
		"publish" => {
			Schema.apply!(schema_ddl, "")?
			Jobs.repeat!(
				"publisher",
				20,
				1.U64,
				|seq| {
					Live.publish!("background", "tick", "seq-${seq.to_str()}") ? |_| "publish failed"
					Host.log!("bg-tick:${seq.to_str()}")
					Ok(Continue({ state: seq + 1, delay_ms: 35 }))
				},
			)?
			Jobs.every!(
				"heartbeat",
				50,
				|| Live.publish!("heartbeat", "beat", "ok"),
			)?
			Ok({ mode: mode })
		}
		"fail_after_register" => {
			Jobs.every!("first", 20, || {
				Host.log!("bg-tick:unexpected-first")
				Live.publish!("unexpected", "tick", "first")
			})?
			Jobs.repeat!("second", 0, 1.U64, |seq| {
				Host.log!("bg-tick:unexpected-second")
				Ok(Continue({ state: seq + 1, delay_ms: 20 }))
			})?
			Err(InitFailed("intentional init failure"))
		}
		"too_many" => {
			register_many!(0, 17)?
			Ok({ mode: mode })
		}
		"duplicate" => {
			Jobs.every!("dup", 50, || Ok({}))?
			Jobs.every!("dup", 50, || Ok({}))?
			Ok({ mode: mode })
		}
		"bad_delay_low" => {
			Jobs.every!("too-fast", 1, || Ok({}))?
			Ok({ mode: mode })
		}
		"bad_delay_high" => {
			Jobs.repeat!("too-slow", 86400001, {}, |_| Ok(Stop))?
			Ok({ mode: mode })
		}
		"bad_name" => {
			Jobs.every!("", 50, || Ok({}))?
			Ok({ mode: mode })
		}
		"bad_name_ctrl" => {
			Jobs.every!("bad\nname", 50, || Ok({}))?
			Ok({ mode: mode })
		}
		"failing_job" => {
			Jobs.every!("flaky", 20, || Err(long_error_message))?
			Jobs.every!("healthy", 35, || Live.publish!("healthy", "ok", "alive"))?
			Ok({ mode: mode })
		}
		"transient_error" => {
			Schema.apply!(schema_ddl, "")?
			Jobs.repeat!(
				"recover",
				15,
				{},
				|_| {
					_ = Host.perform!(
						"db.command",
						Json.to_str({ statements: [{ sql: "INSERT INTO attempts(note) VALUES('try')" }] }),
					)
					count = attempt_count!() ? |_| "count query failed"
					if count < 3 {
						Err("transient-${count.to_str()}")
					} else {
						Live.publish!("transient", "recovered", "attempt-${count.to_str()}") ? |_| "publish failed"
						Host.log!("transient-recovered:${count.to_str()}")
						Ok(Stop)
					}
				},
			)?
			Ok({ mode: mode })
		}
		"bad_runtime_delay" => {
			Jobs.repeat!(
				"invalid-delay",
				15,
				{},
				|_| Ok(Continue({ state: {}, delay_ms: 1 })),
			)?
			Ok({ mode: mode })
		}
		"slow_drain" => {
			Jobs.repeat!(
				"slow",
				15,
				{},
				|_| {
					Host.log!("slow-job-started")
					_ = Effects.time_sleep!(350)
					Live.publish!("drain", "completed", "finished-cleanly") ? |_| "drain publish failed"
					Host.log!("slow-job-finished")
					Ok(Stop)
				},
			)?
			Ok({ mode: mode })
		}
		_ => Err(InitFailed("unknown JOBS_MODE: ${mode}"))
	}
}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, _ctx| {
	path = match req.target.split_first("?") {
		Ok({ before, .. }) => before
		Err(NotFound) => req.target
	}
	match (req.method, path) {
		("GET", "/ping") => Ok(Web.text(200, "pong"))
		("GET", "/inspect") => {
			cursor = Host.perform!("db.cursor", "{}")
			background = Host.perform!("db.events", Json.to_str({ stream: "background", limit: 64.I64 }))
			heartbeat = Host.perform!("db.events", Json.to_str({ stream: "heartbeat", limit: 64.I64 }))
			healthy = Host.perform!("db.events", Json.to_str({ stream: "healthy", limit: 64.I64 }))
			transient = Host.perform!("db.events", Json.to_str({ stream: "transient", limit: 64.I64 }))
			body = "{\"cursor\":${cursor},\"background\":${background},\"heartbeat\":${heartbeat},\"healthy\":${healthy},\"transient\":${transient}}"
			Ok(Web.json(200, body))
		}
		("GET", "/events") => {
			raw = Web.header(req, "last-event-id") ?? match req.target.split_first("?after=") {
				Ok({ after, .. }) => after
				Err(NotFound) => ""
			}
			cur = match raw.split_first(":") {
				Ok({ before, after }) => { epoch: before, revision: I64.from_str(after) ?? 0 }
				Err(NotFound) => { epoch: "", revision: 0.I64 }
			}
			Ok(Web.stream(Live.revisions!("background", cur, || Bool.True)))
		}
		("GET", "/schedule-outside-init") => {
			match Jobs.every!("late", 50, || Ok({})) {
				Ok({}) => Ok(Web.text(500, "unexpectedly allowed"))
				Err(InitFailed(msg)) => Ok(Web.text(400, msg))
			}
		}
		("GET", "/stop") => Ok(Web.stop_after!(Web.text(200, "stopping"), 0))
		_ => Ok(Web.text(404, "Not found"))
	}
}

shutdown! : Context => {}
shutdown! = |_ctx| Host.log!("jobs-fixture shutdown")
