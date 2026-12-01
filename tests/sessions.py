import sqlite3
import sys
import tempfile
from pathlib import Path
from http_app import listener,stop
from approvals import request


def verify(binary):
    with tempfile.TemporaryDirectory() as work:
        db=Path(work)/"auth.db"
        proc,port=listener(binary,ROC_WEB_DB=str(db))
        try:
            status,csrf,headers=request(port,"/login",method="POST")
            assert status==201,(status,csrf)
            cookie=headers["set-cookie"]
            assert all(flag in cookie for flag in ["__Host-session=","; Path=/","; Secure","; HttpOnly","; SameSite=Lax"])
            value=cookie.split(";",1)[0]
            hdr={"Cookie":value}
            assert request(port,"/",extra=hdr)[:2]==(200,b"user")
            assert request(port,"/",extra={"Cookie":value+"; "+value})[0]==401
            assert request(port,"/logout",method="POST",extra=hdr)[0]==403
            with sqlite3.connect(db) as con:
                (stored,)=con.execute("SELECT token_hash FROM web_sessions").fetchone()
                assert len(stored)==64 and value.split("=")[1] not in stored
            assert request(port,"/logout",method="POST",extra={**hdr,"X-CSRF-Token":csrf.decode()})[0]==200
            assert request(port,"/",extra=hdr)[0]==401
        finally:stop(proc)
        print("Session lookup, hashed token, CSRF, duplicate-cookie rejection and revocation passed.")
if __name__=="__main__":verify(sys.argv[1])
