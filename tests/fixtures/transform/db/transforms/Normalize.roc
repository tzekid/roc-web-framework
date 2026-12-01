Normalize := [].{
	row : Str -> Try(Str, Str)
	row = |input| {
		parsed : Try({ id : I64, value : Str }, _)
		parsed = Json.parse(input)
		data = parsed ? |_| "Invalid row"
		if data.value == "refuse" {
			Err("Cannot migrate this row")
		} else {
			Ok(Json.to_str({ id: data.id, value: data.value.trim().concat("!") }))
		}
	}
}
