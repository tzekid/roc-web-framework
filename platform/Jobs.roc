## Bounded in-process repeating background jobs.
##
## Applications may opt in during `init!` to register a small finite number of
## repeating effectful callbacks (for example, calling `Live.publish!` or
## `Db.command!` while no HTTP request is running). Callbacks execute off the
## network event loop, are suppressed during migration rehearsal
## (`ROC_WEB_REHEARSE=1`), discarded if `init!` fails, and drained before
## generation retirement or process shutdown.
import Host

Jobs := [].{
	## Maximum number of background jobs that may be registered per generation.
	max_jobs : U32
	max_jobs = 16

	## Minimum repeating delay between ticks, in milliseconds.
	min_delay_ms : U64
	min_delay_ms = 10

	## Maximum delay between ticks, in milliseconds (24 hours).
	max_delay_ms : U64
	max_delay_ms = 86400000

	## Maximum consecutive errors before a job is automatically stopped.
	max_consecutive_errors : U32
	max_consecutive_errors = 5

	## Transition returned by a stateful repeating background job.
	Step(state) := [
		Continue({ state : state, delay_ms : U64 }),
		Stop,
	]

	## Register a fixed-interval repeating effectful callback during `init!`.
	##
	## `interval_ms` must be between `min_delay_ms` (10) and `max_delay_ms`
	## (86400000). The first execution occurs after `interval_ms` milliseconds.
	## Returning `Err(...)` logs a bounded error and retries with bounded
	## exponential backoff up to `max_consecutive_errors` consecutive failures.
	every! : Str, U64, (() => Try({}, err)) => Try({}, [InitFailed(Str)])
	every! = |name, interval_ms, run!| {
		if interval_ms < min_delay_ms or interval_ms > max_delay_ms {
			Err(InitFailed("background job interval must be between 10 and 86400000 milliseconds"))
		} else {
			repeat!(
				name,
				interval_ms,
				{},
				|_| {
					match run!() {
						Ok({}) => Ok(Continue({ state: {}, delay_ms: interval_ms }))
						Err(err) => Err(err)
					}
				},
			)
		}
	}

	## Register a stateful repeating effectful callback during `init!`.
	##
	## `initial_delay_ms` must be between 0 and `max_delay_ms` (86400000). Each
	## execution receives the previous state and returns `Continue` with the next
	## state and delay (`min_delay_ms..=max_delay_ms`), `Stop` to finish cleanly,
	## or `Err(...)` to log a bounded error and retry with the same state under
	## bounded backoff (stopping after `max_consecutive_errors` consecutive errors).
	repeat! : Str, U64, state, (state => Try(Step(state), err)) => Try({}, [InitFailed(Str)])
	repeat! = |name, initial_delay_ms, initial_state, step!| {
		from_state : state -> Host.Job
		from_state = |state|
			Host.job_from(
				|_tick| {
					match step!(state) {
						Ok(Continue({ state: next_state, delay_ms })) =>
							Host.job_continue(from_state(next_state), delay_ms)
						Ok(Stop) => Host.job_stop
						Err(err) => Host.job_error(from_state(state), Str.inspect(err))
					}
				},
			)

		err = Host.schedule!(name, initial_delay_ms, from_state(initial_state))
		if err.is_empty() {
			Ok({})
		} else {
			Err(InitFailed(err))
		}
	}
}
