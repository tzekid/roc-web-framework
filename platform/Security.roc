import Host

## A cryptographically random 128-bit token, encoded as lowercase hexadecimal.
Security := [].{
	token! : () => Str
	token! = || Host.token!()

	matches! : Str, Str => Bool
	matches! = |left, right| Host.secret_matches!(left, right)

	hex! : List(U8) => Str
	hex! = |bytes| Host.hex!(bytes)

	unhex! : Str => Try(List(U8), [InvalidHex])
	unhex! = |text| {
		if text.is_empty() {
			return Ok([])
		}
		bytes = Host.unhex!(text)
		if bytes.is_empty() {
			Err(InvalidHex)
		} else {
			Ok(bytes)
		}
	}
	digest! : Str => Str
	digest! = |text| Host.digest!(text)
}
