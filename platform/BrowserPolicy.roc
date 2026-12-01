import Web
BrowserPolicy := [].{

	## Add response headers for a site serving its own scripts, styles and images.
	same_origin : Web.Response -> Web.Response
	same_origin = |response| {
		typed = Web.with_header(response, "x-content-type-options", "nosniff")
		ref = Web.with_header(typed, "referrer-policy", "same-origin")
		Web.with_header(ref, "content-security-policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	}

	## Include credentials only for an explicitly matched origin.
	cors : Web.Request, List(Str), Bool, Web.Response -> Web.Response
	cors = |req, origins, credentials, response| {
		varied = Web.with_header(response, "vary", "Origin")
		match Web.header(req, "origin") {
			Ok(origin) if origins.contains(origin) => {
				allowed = Web.with_header(varied, "access-control-allow-origin", origin)
				if credentials {
					Web.with_header(allowed, "access-control-allow-credentials", "true")
				} else {
					allowed
				}
			}
			_ => varied
		}
	}
}
