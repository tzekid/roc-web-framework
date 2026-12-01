import Transform
import Sse

Host := [].{
	Job := [Job(Box(U64 => JobStep))]
	JobStep := [
		ContinueJob({ job : Job, delay_ms : U64 }),
		StopJob,
		ErrorJob({ job : Job, message : Str }),
	]

	job_from : (U64 => JobStep) -> Job
	job_from = |step!| Job(Box.box(step!))

	job_continue : Job, U64 -> JobStep
	job_continue = |job, delay_ms| ContinueJob({ job, delay_ms })

	job_stop : JobStep
	job_stop = StopJob

	job_error : Job, Str -> JobStep
	job_error = |job, message| ErrorJob({ job, message })

	run_job! : Job, U64 => JobStep
	run_job! = |Job(boxed), tick| (Box.unbox(boxed))(tick)

	drop_job! : Job => {}
	drop_job! = |_job| {}

	FeedHit : {
		hit : Bool,
		status : Str,
		event : Str,
		next_epoch : Str,
		next_revision : I64,
		has_events : Bool,
		has_more : Bool,
		data : Str,
	}

	perform! : Str, Str => Str
	feed_lookup! : Str, Str, Str, I64, I64 => FeedHit
	log! : Str => {}
	stream! : Sse.Source => {}
	file! : Str => {}
	token! : () => Str
	secret_matches! : Str, Str => Bool
	hex! : List(U8) => Str
	unhex! : Str => List(U8)
	schema! : Str, Str => Str
	digest! : Str => Str
	schema_map! : Str, Str, Transform => Str
	configure! : Str, U16, U32, U32, U64 => Str
	stop! : U8 => {}
	schedule! : Str, U64, Job => Str
}
