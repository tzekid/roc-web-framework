import pf.Schema
import "../db/schema.sql" as ddl : Str
ledger : Str
ledger = ""
Database := [].{
    open! : () => Try({},[InitFailed(Str)])
    open! = || Schema.apply!(ddl, ledger)
}
