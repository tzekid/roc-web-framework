import Web
import Host
Upload := [].{
	Part : { index : U64, kind : Str, bytes : U64 }
	Info : { mode : Str, total_bytes : U64, parts : List(Part) }
	Published : { bytes : U64, sha256 : Str, path : Str }
	Error : [NotStaged, UploadFailed(Str)]
	inspect! : Web.Request => Try(Info, Error)
	inspect! = |req| {
		handle = Web.header(req, "x-roc-web-upload-handle") ? |_| NotStaged
		raw = Host.perform!("upload.inspect", Json.to_str({ handle: handle }))
		reply : Try({ ok : Info }, _)
		reply = Json.parse(raw)
		match reply {
			Ok(r) => Ok(r.ok)
			Err(_) => Err(UploadFailed("Cannot inspect staged upload"))
		}
	}

	## Choose the destination after checking the actor. Publishing consumes the part.
	publish! : Web.Request, U64, Str, Str => Try(Published, Error)
	publish! = |req, part, root, path| {
		handle = Web.header(req, "x-roc-web-upload-handle") ? |_| NotStaged
		raw = Host.perform!("upload.publish", Json.to_str({ handle, part, root, path }))
		reply : Try({ ok : Published }, _)
		reply = Json.parse(raw)
		match reply {
			Ok(r) => Ok(r.ok)
			Err(_) => Err(UploadFailed("Cannot publish staged part"))
		}
	}
}
