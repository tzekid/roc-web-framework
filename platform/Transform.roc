## A pure migration receives a versioned transform name and one JSON row.
Transform := [Mapper(Box((Str, Str -> Try(Str, Str))))].{
	from : (Str, Str -> Try(Str, Str)) -> Transform
	from = |f| Mapper(Box.box(f))
	row : Transform, Str, Str -> Try(Str, Str)
	row = |Mapper(box), name, input| (Box.unbox(box))(name, input)
	drop : Transform -> {}
	drop = |_value| {}
}
