"""Talk to the actual editor server using LSP framing and unsaved buffers."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
def main():
    with tempfile.TemporaryDirectory() as work:
        d=Path(work)/"views";d.mkdir()
        t=d/"Account.rocstache";t.write_text("<h1>{{name}}</h1>")
        p=subprocess.Popen([sys.executable,ROOT/"web","lsp"],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        def send(method,params,id=None):
            m={"jsonrpc":"2.0","method":method,"params":params}
            if id is not None:m["id"]=id
            b=json.dumps(m).encode();p.stdin.write(f"Content-Length: {len(b)}\r\n\r\n".encode()+b);p.stdin.flush()
        def receive():
            h=p.stdout.readline();assert h.startswith(b"Content-Length:"),h;n=int(h.split(b":")[1])
            assert p.stdout.readline()==b"\r\n"
            return json.loads(p.stdout.read(n))
        try:
            send("initialize",{},1);assert receive()["result"]["capabilities"]["hoverProvider"]
            send("textDocument/didOpen",{"textDocument":{"uri":t.as_uri(),"languageId":"rocstache","version":1,"text":t.read_text()}})
            assert receive()["params"]["diagnostics"]==[]
            send("textDocument/hover",{"textDocument":{"uri":t.as_uri()},"position":{"line":0,"character":6}},2)
            assert "name" in receive()["result"]["contents"]["value"]
            send("textDocument/completion",{"textDocument":{"uri":t.as_uri()},"position":{"line":0,"character":6}},3)
            assert "name" in [o["label"] for o in receive()["result"]]
            send("textDocument/didChange",{"textDocument":{"uri":t.as_uri(),"version":2},"contentChanges":[{"text":"<h1>{{name}}</div>"}]})
            errors=receive()["params"]["diagnostics"];assert len(errors)>=1 and errors[0]["severity"]==1
            send("shutdown",{},4);assert receive()["result"] is None
            send("exit",{});assert p.wait(timeout=5)==0
        finally:
            if p.poll() is None:p.kill();p.wait()
        print("Editor diagnostics, completion and contract hover passed against unsaved content.")
if __name__=="__main__":main()
