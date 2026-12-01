import Sse

Host := [].{
	perform! : Str, Str => Str
	log! : Str => {}
	stream! : Sse.Source => {}
	file! : Str => {}
	token! : () => Str
	secret_matches! : Str, Str => Bool
	hex! : List(U8) => Str
	unhex! : Str => List(U8)
	schema! : Str, Str => Str
}
