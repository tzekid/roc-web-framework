import Sse
import Host
import Db

## Explicitly shared non-personal topic projections backed by an immutable
## durable stream cursor and a commit-aware bounded host cache.
##
## Use `subscribe_shared!` ONLY for topic projections whose projected frame
## payload is identical across all authorized subscribers at the same durable
## cursor `(topic, projection, epoch, after_revision, limit)`. Individual
## subscriber authorization (`allowed!`) is re-evaluated on every transition
## and is never cached or shared across streams.
Feed := [].{
	Cursor : { epoch : Str, revision : I64 }

	ProjectedBatch : {
		status : Str,
		event : Str,
		next_cursor : Cursor,
		has_events : Bool,
		has_more : Bool,
		data : Str,
	}

	SharedTopic : {
		topic : Str,
		projection : Str,
		limit : I64,
		retry_ms : U64,
		heartbeat_ms : U64,
		use_cache : Bool,
	}

	HitWire : {
		ok : {
			hit : Bool,
			has_more : Bool,
			status : Str,
			event : Str,
			next_epoch : Str,
			next_revision : I64,
			has_events : Bool,
			data : Str,
		},
	}

	MissWire : {
		ok : {
			hit : Bool,
			ticket : I64,
			commit_gen : I64,
			invalidation_gen : I64,
		},
	}

	StreamState : {
		cursor : Cursor,
		ready_sent : Bool,
		replay_on_connect : Bool,
	}

	## Return JSON statistics from the bounded shared projection cache.
	stats! : () => Str
	stats! = || Host.perform!("feed.stats", "{}")

	## Explicitly invalidate all cached projections.
	invalidate! : () => Str
	invalidate! = || Host.perform!("feed.invalidate", "{}")

	step_from_batch : SharedTopic, StreamState, ProjectedBatch -> Try(Sse.Step(StreamState), [FeedFailed])
	step_from_batch = |cfg, state, batch| {
		next = batch.next_cursor
		if batch.status == "ok" and !batch.has_events {
			return Ok(Wait({ state: { ..state, cursor: next }, wake: OnRevision(cfg.heartbeat_ms) }))
		}
		id = Sse.event_id("${next.epoch}:${next.revision.to_str()}") ? |_| FeedFailed
		event = Sse.Event.named_with(batch.event, [batch.data], { id, retry: Sse.retry_after(cfg.retry_ms) })
		wake = if batch.status == "ok" and batch.has_more {
			Sse.Wake.Immediately
		} else {
			Sse.Wake.OnRevision(cfg.heartbeat_ms)
		}
		Ok(Emit({ event, state: { ..state, cursor: next }, wake }))
	}

	load_cached! : SharedTopic, Cursor, (Cursor => Try(ProjectedBatch, [FeedFailed])) => Try(ProjectedBatch, [FeedFailed])
	load_cached! = |cfg, cursor, load!| {
		if !cfg.use_cache {
			return load!(cursor)
		}
		fast = Host.feed_lookup!(cfg.topic, cfg.projection, cursor.epoch, cursor.revision, cfg.limit)
		if fast.hit {
			return Ok({
				status: fast.status,
				event: fast.event,
				next_cursor: { epoch: fast.next_epoch, revision: fast.next_revision },
				has_events: fast.has_events,
				has_more: fast.has_more,
				data: fast.data,
			})
		}
		lookup_json = Json.to_str({
			topic: cfg.topic,
			projection: cfg.projection,
			epoch: cursor.epoch,
			after_revision: cursor.revision,
			limit: cfg.limit,
		})
		raw = Host.perform!("feed.lookup", lookup_json)
		if raw.starts_with("{\"ok\":{\"hit\":true") {
			parsed : Try(HitWire, _)
			parsed = Json.parse(raw)
			hit = (parsed ? |_| FeedFailed).ok
			return Ok({
				status: hit.status,
				event: hit.event,
				next_cursor: { epoch: hit.next_epoch, revision: hit.next_revision },
				has_events: hit.has_events,
				has_more: hit.has_more,
				data: hit.data,
			})
		}
		if raw.starts_with("{\"ok\":{\"hit\":false") {
			parsed : Try(MissWire, _)
			parsed = Json.parse(raw)
			miss = (parsed ? |_| FeedFailed).ok
			match load!(cursor) {
				Ok(batch) => {
					store_json = Json.to_str({
						topic: cfg.topic,
						projection: cfg.projection,
						epoch: cursor.epoch,
						after_revision: cursor.revision,
						limit: cfg.limit,
						ticket: miss.ticket,
						commit_gen: miss.commit_gen,
						invalidation_gen: miss.invalidation_gen,
						status: batch.status,
						event: batch.event,
						next_epoch: batch.next_cursor.epoch,
						next_revision: batch.next_cursor.revision,
						has_events: batch.has_events,
						has_more: batch.has_more,
						data: batch.data,
					})
					_ = Host.perform!("feed.store", store_json)
					return Ok(batch)
				}
				Err(err) => {
					if miss.ticket != 0 {
						_ = Host.perform!("feed.cancel", Json.to_str({ ticket: miss.ticket }))
					}
					return Err(err)
				}
			}
		}
		# Graceful fallback when the host runtime does not wire `feed.*`.
		load!(cursor)
	}

	## Subscribe to an explicitly shared non-personal topic projection.
	##
	## - `cfg` identifies the shared topic, projection version, page limit, and
	##   whether the commit-aware shared host cache is enabled.
	## - `initial` is this subscriber's own immutable durable cursor (empty epoch
	##   resolves current database head unless `replay_on_connect` is true).
	## - `allowed!` is re-checked for this individual stream on every transition;
	##   returning `Bool.False` terminates the stream immediately.
	## - `load!` reads durable events at the given cursor and projects them into
	##   a non-personal `ProjectedBatch` (executed once per single-flight miss).
	subscribe_shared! :
		SharedTopic,
		Cursor,
		Bool,
		(() => Bool),
		(Cursor => Try(ProjectedBatch, [FeedFailed]))
		=> Sse.Source
	subscribe_shared! = |cfg, initial, replay_on_connect, allowed!, load!| {
		start_state : StreamState
		start_state = {
			cursor: initial,
			ready_sent: Bool.False,
			replay_on_connect,
		}
		Sse.unfold!(
			start_state,
			|state| {
				if !allowed!() {
					return Ok(End)
				}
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
					event = Sse.Event.named_with("ready", [data], { id, retry: Sse.retry_after(cfg.retry_ms) })
					wake = if state.replay_on_connect {
						Sse.Wake.Immediately
					} else {
						Sse.Wake.OnRevision(cfg.heartbeat_ms)
					}
					return Ok(Emit({
						event,
						state: { ..state, cursor: start_cursor, ready_sent: Bool.True },
						wake,
					}))
				}
				batch = load_cached!(cfg, state.cursor, load!)?
				step_from_batch(cfg, state, batch)
			},
		)
	}
}
