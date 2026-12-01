import Transform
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
	digest! : Str => Str
	schema_map! : Str, Str, Transform => Str
	configure! : Str, U16, U32, U32, U64 => Str
	stop! : U8 => {}
}
