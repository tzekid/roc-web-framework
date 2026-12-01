import Sse

Host := [].{
	perform! : Str, Str => Str
	log! : Str => {}
	stream! : Sse.Source => {}
	file! : Str => {}
}
