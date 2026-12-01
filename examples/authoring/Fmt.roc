## Pure formatting helpers called from template expressions.
Fmt :: [].{

	## Format a count and singular/plural noun, e.g. `1 dish` or `3 dishes`.
	plural : U64, Str, Str -> Str
	plural = |count, one, many| {
		noun = if count == 1 {
			one
		} else {
			many
		}
		"${count.to_str()} ${noun}"
	}

	## Format a whole-unit price with currency suffix.
	price_kr : U32 -> Str
	price_kr = |amount| "${amount.to_str()} kr"
}

expect Fmt.plural(0, "dish", "dishes") == "0 dishes"
expect Fmt.plural(1, "dish", "dishes") == "1 dish"
expect Fmt.plural(3, "dish", "dishes") == "3 dishes"
expect Fmt.price_kr(145) == "145 kr"
