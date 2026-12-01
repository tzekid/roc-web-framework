platform "roc-web-framework"
	requires {
		[Context : context] for program : {
			init! : () => Try(context, [InitFailed(Str)]),
			respond! : Web.Request, context => Try(Web.Response, [RequestFailed(Str)]),
			shutdown! : context => {},
		}
	}
	exposes [Host, Web]
	packages {}
	provides {
		"rf_roc_init": init_for_host!,
		"rf_roc_respond": respond_for_host!,
		"rf_roc_shutdown": shutdown_for_host!,
	}
	hosted {
		"rf_roc_log": Host.log!,
		"rf_roc_perform": Host.perform!,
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

import Web
import Host

init_for_host! : () => Try(Box(Context), [InitFailed(Str)])
init_for_host! = || (program.init!)().map_ok(Box.box)

respond_for_host! : Web.Request, Box(Context) => Web.Response
respond_for_host! = |request, boxed| {
	match (program.respond!)(request, Box.unbox(boxed)) {
		Ok(response) => response
		Err(RequestFailed(message)) => {
			Host.log!(message)
			Web.text(500, "Internal server error")
		}
	}
}

shutdown_for_host! : Box(Context) => {}
shutdown_for_host! = |boxed| (program.shutdown!)(Box.unbox(boxed))
