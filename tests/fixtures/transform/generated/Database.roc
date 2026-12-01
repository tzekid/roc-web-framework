import pf.Schema
import "../db/schema.sql" as ddl : Str
import "transforms.sql" as ledger : Str
import ../db/transforms/Normalize
Database := [].{
    open! : () => Try({},[InitFailed(Str)])
    open! = || Schema.with_transforms!(ddl,ledger,|name,input| match name {
            "Normalize@598498bdffe150319946ab7328c5eedc1fe675a70cd82dd5dcf884d4e379ec04" => Normalize.row(input)
            _ => Err("Unknown migration transform")
        })
}
