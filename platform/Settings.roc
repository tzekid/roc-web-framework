import Host
Settings := [].{
	Config : { address : Str, port : U16, connections : U32, jobs : U32, body_bytes : U64 }
	defaults : Config
	defaults = { address: "127.0.0.1", port: 8080, connections: 256, jobs: 64, body_bytes: 1048576 }

	## Set defaults in init!. Environment settings override the application's defaults.
	configure! : Config => Try({}, [InitFailed(Str)])
	configure! = |cfg| {
		error = Host.configure!(cfg.address, cfg.port, cfg.connections, cfg.jobs, cfg.body_bytes)
		if error.is_empty() {
			Ok({})
		} else {
			Err(InitFailed(error))
		}
	}
}
