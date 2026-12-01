import Sse
import Host
Live := [].{
	Cursor : { epoch : Str, revision : I64 }

	## Publish outside a request, or append your own event inside a db.command transaction.
	publish! : Str, Str, Str => Try({}, [PublishFailed])
	publish! = |topic, name, value| {
		message = { statements: [{ sql: "SELECT 1" }], events: [{ stream: topic, type: name, payload: value }] }
		result = Host.perform!("db.command", Json.to_str(message))
		if result.starts_with("{\"ok\":") {
			Ok({})
		} else {
			Err(PublishFailed)
		}
	}

	## Recheck the application access policy at each transition. The event data
	## describes a revision, a history gap or a reset after restoring a backup.
	revisions! : Str, Cursor, (() => Bool) => Sse.Source
	revisions! = |topic, initial, allowed!| {
		Sse.unfold!(
			initial,
			|cursor| {
				if !allowed!() {
					return Ok(End)
				}
				raw = Host.perform!("db.events", Json.to_str({ cursor, stream: topic, limit: 64.I64 }))
				parsed : Try({ ok : { status : Str, events : List({ revision : I64 }), next_cursor : Cursor } }, _)
				parsed = Json.parse(raw)
				batch = parsed ? |_| FeedFailed
				next = batch.ok.next_cursor
				if batch.ok.events.is_empty() and batch.ok.status == "ok" {
					Ok(Wait({ state: next, wake: OnRevision(15000) }))
				} else {
					id = Sse.event_id("${next.epoch}:${next.revision.to_str()}") ? |_| FeedFailed
					event = Sse.Event.named_with("revision", [batch.ok.status], { id, retry: Sse.retry_after(300) })
					Ok(Emit({ state: next, event, wake: Immediately }))
				}
			},
		)
	}
}
