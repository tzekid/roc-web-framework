import Host
Schema := [].{

	## Reconcile a declared STRICT schema and its append-only SQL ledger during init.
	apply! : Str, Str => Try({}, [InitFailed(Str)])
	apply! = |ddl, ledger| {
		err = Host.schema!(ddl, ledger)
		if err.is_empty() {
			Ok({})
		} else {
			Err(InitFailed(err))
		}
	}
}
