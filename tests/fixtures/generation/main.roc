app [Context, program] { pf: platform "../../../platform/main.roc" }

import pf.Effects
import pf.Host
import pf.Html
import pf.Security
import pf.Sse
import pf.Web
import generated/Panel
import generated/Routes

Context : {
	gen_label : Str,
	boot_token : Str,
	state_note : Str,
	gate_dir : Str,
}

StreamState : {
	stream_id : Str,
	owner_gen : Str,
	owner_token : Str,
	owner_note : Str,
	gate_dir : Str,
	stream_nonce : Str,
	phase : U64,
	polls : U64,
}

gen_label : Str
gen_label = "gen0"

state_note : Str
state_note = "alpha-v0"

step_formula : U64 -> Str
step_formula = |step| "g0-code:${(step * 10 + 1).to_str()}"

program = { init!, respond!, shutdown! }

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
	boot_token = Security.token!()
	gate_dir = match Effects.env_get!("GEN_GATE_DIR") {
		Ok(Some(v)) => v
		_ => ""
	}
	Host.log!("GEN_INIT gen=${gen_label} token=${boot_token}")
	Ok({
		gen_label,
		boot_token,
		state_note,
		gate_dir,
	})
}

shutdown! : Context => {}
shutdown! = |ctx| {
	Host.log!("GEN_SHUTDOWN gen=${ctx.gen_label} token=${ctx.boot_token}")
}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, ctx| {
	match Routes.match_route(req) {
		Matched(Home) => {
			page = Panel.render({
				gen: ctx.gen_label,
				token: ctx.boot_token,
				state_note: ctx.state_note,
			})
			Ok(Html.ok(page))
		}
		Matched(Info) => {
			body = Effects.json_obj([
				Effects.json_kv("gen", Effects.json_escape_str(ctx.gen_label)),
				Effects.json_kv("token", Effects.json_escape_str(ctx.boot_token)),
				Effects.json_kv("note", Effects.json_escape_str(ctx.state_note)),
			])
			Ok(Web.json(200, body))
		}
		Matched(Stream({ id })) => {
			stream_nonce = Security.token!()
			initial : StreamState
			initial = {
				stream_id: id,
				owner_gen: ctx.gen_label,
				owner_token: ctx.boot_token,
				owner_note: ctx.state_note,
				gate_dir: ctx.gate_dir,
				stream_nonce,
				phase: 0,
				polls: 0,
			}
			Ok(Web.stream(Sse.unfold!(initial, tick!)))
		}
		MethodNotAllowed({ allowed }) =>
			Ok(Web.reply(405, Routes.method_not_allowed_headers(allowed), Str.to_utf8("Method not allowed")))
		NotFound =>
			Ok(Web.text(404, "Not found"))
	}
}

tick! : StreamState => Try(Sse.Step(StreamState), [GateFailed(Str)])
tick! = |st| {
	if st.phase == 0 {
		payload = "phase=0|stream=${st.stream_id}|gen=${st.owner_gen}|token=${st.owner_token}|note=${st.owner_note}|nonce=${st.stream_nonce}|calc=${step_formula(0)}|polls=0"
		Ok(Emit({
			event: Sse.Event.data(payload),
			state: { ..st, phase: 1 },
			wake: After(25),
		}))
	} else if st.phase == 1 {
		if Str.is_empty(st.gate_dir) {
			payload = "phase=1|stream=${st.stream_id}|gen=${st.owner_gen}|token=${st.owner_token}|note=${st.owner_note}|nonce=${st.stream_nonce}|calc=${step_formula(1)}|polls=${st.polls.to_str()}|gate=nogate"
			Ok(Emit({
				event: Sse.Event.data(payload),
				state: { ..st, phase: 2 },
				wake: After(10),
			}))
		} else {
			rel = "${st.stream_id}.release"
			match Effects.fs_stat!({ root: st.gate_dir, path: rel }) {
				Ok(info) if info.exists => {
					gate_text = match Effects.fs_read_text!({ root: st.gate_dir, path: rel, max_bytes: 256 }) {
						Ok(file) => file.content
						Err(_) => "released"
					}
					payload = "phase=1|stream=${st.stream_id}|gen=${st.owner_gen}|token=${st.owner_token}|note=${st.owner_note}|nonce=${st.stream_nonce}|calc=${step_formula(1)}|polls=${st.polls.to_str()}|gate=${gate_text}"
					Ok(Emit({
						event: Sse.Event.data(payload),
						state: { ..st, phase: 2 },
						wake: After(10),
					}))
				}
				Ok(_) =>
					Ok(Wait({
						state: { ..st, polls: st.polls + 1 },
						wake: After(25),
					}))
				Err(err) => Err(GateFailed(Effects.error_to_str(err)))
			}
		}
	} else if st.phase == 2 {
		payload = "phase=2|stream=${st.stream_id}|gen=${st.owner_gen}|token=${st.owner_token}|note=${st.owner_note}|nonce=${st.stream_nonce}|calc=${step_formula(2)}|polls=${st.polls.to_str()}"
		Ok(Emit({
			event: Sse.Event.data(payload),
			state: { ..st, phase: 3 },
			wake: Immediately,
		}))
	} else {
		Ok(End)
	}
}
