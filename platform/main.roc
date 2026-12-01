platform "roc-web-framework"
	requires {
		[Context : context] for program : {
			init! : () => Try(context, [InitFailed(Str)]),
			respond! : Web.Request, context => Try(Web.Response, [RequestFailed(Str)]),
			shutdown! : context => {},
		}
	}
	exposes [Body, BrowserPolicy, Db, Effects, Feed, Host, Html, Inbound, Jobs, Live, MultipartFormData, Schema, Security, Session, Settings, Sse, Upload, Url, Web]
	packages {}
	provides {
		"rf_roc_advance": advance!,
		"rf_roc_drop_job": drop_job!,
		"rf_roc_drop_source": drop_source!,
		"rf_roc_drop_transform": drop_transform,
		"rf_roc_init": init_for_host!,
		"rf_roc_respond": respond_for_host!,
		"rf_roc_run_job": run_job!,
		"rf_roc_shutdown": shutdown_for_host!,
		"rf_roc_transform": transform_row,
	}
	hosted {
		"rf_roc_configure": Host.configure!,
		"rf_roc_digest": Host.digest!,
		"rf_roc_equal": Host.secret_matches!,
		"rf_roc_feed_lookup": Host.feed_lookup!,
		"rf_roc_file": Host.file!,
		"rf_roc_hex": Host.hex!,
		"rf_roc_log": Host.log!,
		"rf_roc_perform": Host.perform!,
		"rf_roc_schedule": Host.schedule!,
		"rf_roc_schema": Host.schema!,
		"rf_roc_schema_map": Host.schema_map!,
		"rf_roc_stop": Host.stop!,
		"rf_roc_stream": Host.stream!,
		"rf_roc_token": Host.token!,
		"rf_roc_unhex": Host.unhex!,
	}
	targets: {
		inputs_dir: "targets/",
		arm64mac: {
			inputs: [app],
			output: Archive,
		},
		x64mac: {
			inputs: [app],
			output: Archive,
		},
		arm64musl: {
			inputs: [app],
			output: Archive,
		},
		x64musl: {
			inputs: [app],
			output: Archive,
		},
		x64v1musl: {
			inputs: [app],
			output: Archive,
		},
		x64glibc: {
			inputs: [app],
			output: Archive,
		},
		arm64glibc: {
			inputs: [app],
			output: Archive,
		},
		x64win: {
			inputs: [app],
			output: Archive,
		},
	}

import Security
import Sse
import Url
import MultipartFormData
import Html
import Db
import Effects
import Feed
import Live
import Inbound
import Jobs
import Schema
import Session
import Body
import BrowserPolicy
import Transform
import Upload
import Settings
import Web
import Host

init_for_host! : () => Try(Box(Context), [InitFailed(Str)])
init_for_host! = || (program.init!)().map_ok(Box.box)

respond_for_host! : Web.Request, Box(Context) => Web.Message
respond_for_host! = |request, boxed| {
	match (program.respond!)(request, Box.unbox(boxed)) {
		Ok(response) => Web.to_message!(response)
		Err(RequestFailed(message)) => {
			Host.log!(message)
			Web.to_message!(Web.text(500, "Internal server error"))
		}
	}
}

shutdown_for_host! : Box(Context) => {}
shutdown_for_host! = |boxed| (program.shutdown!)(Box.unbox(boxed))

advance! : Sse.Source, U64 => Sse.StepToHost
advance! = |source, generation| Sse.advance_for_host!(source, generation)

drop_source! : Sse.Source => {}
drop_source! = |source| Sse.drop_source_for_host!(source)

transform_row : Transform, Str, Str -> Try(Str, Str)
transform_row = |mapper, name, row| Transform.row(mapper, name, row)

drop_transform : Transform -> {}
drop_transform = |mapper| Transform.drop(mapper)

run_job! : Host.Job, U64 => Host.JobStep
run_job! = |job, tick| Host.run_job!(job, tick)

drop_job! : Host.Job => {}
drop_job! = |job| Host.drop_job!(job)
