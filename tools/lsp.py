"""Language Server Protocol support for Roc web templates over standard I/O."""
import html.parser
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlparse
from urllib.request import url2pathname
import views

HTML_TAGS = "a article aside audio body button code div fieldset footer form h1 h2 h3 head header html img input label li link main meta nav ol option p script section select source span strong style table tbody td textarea th thead title tr ul video".split()
VOID = set("area base br col embed hr img input link meta param source track wbr".split())
OPTIONAL = set("html head body p li dt dd option thead tbody tfoot tr td th".split())


def send(payload):
    body=json.dumps({"jsonrpc":"2.0",**payload},ensure_ascii=False).encode()
    sys.stdout.buffer.write(f"Content-Length: {len(body)}\r\n\r\n".encode()+body)
    sys.stdout.buffer.flush()


def receive():
    size=None
    while True:
        line=sys.stdin.buffer.readline()
        if not line:return None
        if not line.strip():break
        k,_,v=line.partition(b":")
        if k.lower()==b"content-length":size=int(v)
    if size is None or not 1<=size<=16*1024*1024:raise ValueError("invalid LSP frame length")
    return json.loads(sys.stdin.buffer.read(size))


def path_for(uri):
    url=urlparse(uri)
    if url.scheme!="file" or url.netloc not in ("","localhost"):return None
    return Path(url2pathname(url.path)).resolve()


class Markup(html.parser.HTMLParser):
    def __init__(self):
        super().__init__();self.stack=[];self.errors=[]
    def handle_starttag(self,tag,attrs):
        if tag not in VOID:self.stack.append((tag,self.getpos()))
    def handle_endtag(self,tag):
        if tag in VOID:return
        if tag not in [t for t,_ in self.stack]:
            self.errors.append((*self.getpos(),f"Closing </{tag}> has no opening tag"));return
        while self.stack:
            t,_=self.stack.pop()
            if t==tag:break
            if t not in OPTIONAL:self.errors.append((*self.getpos(),f"Close <{t}> before </{tag}>"))


def diagnostic(text,line,col,msg):
    lines=text.splitlines()
    prefix=lines[line][:col] if 0<=line<len(lines) else ""
    pos={"line":max(0,line),"character":len(prefix.encode("utf-16-le"))//2}
    return {"range":{"start":pos,"end":pos},"severity":1,"source":"roc-web","message":msg}


class Session:
    def __init__(self):
        self.open={};self.contracts={};self.shutdown=False

    def check(self):
        issues={p:[] for p in self.open};self.contracts.clear()
        roots={next((d for d in p.parents if d.name in {"views","templates"}),p.parent) for p in self.open}
        for root in roots:
            try:
                result=views.compile_views(src_dir=root,out_dir=None,html_import="pf.Html",write=False,documents=self.open)
                for t in result["templates"]:self.contracts[root/t["source"]]=t["ctx"]
            except views.ViewError as e:
                for d in e.diagnostics:
                    p=(root/d.file).resolve()
                    if p in issues:issues[p].append(diagnostic(self.open[p],d.line-1,d.col-1,d.message))
        for p,source in self.open.items():
            markup=Markup()
            # Tag positions remain stable within each line, including multiline template headers.
            masked=re.sub(r"\{\{.*?\}\}",lambda m:re.sub(r"[^\n]"," ",m.group()),source,flags=re.S)
            markup.feed(masked);markup.close()
            for tag,(line,col) in markup.stack:
                if tag not in OPTIONAL:markup.errors.append((line,col,f"Unclosed <{tag}>"))
            for line,col,msg in markup.errors:issues[p].append(diagnostic(source,line-1,col,msg))
            send({"method":"textDocument/publishDiagnostics","params":{"uri":p.as_uri(),"diagnostics":issues[p]}})

    def call(self,method,params):
        if method=="initialize":
            return {"capabilities":{"textDocumentSync":1,"hoverProvider":True,"completionProvider":{"triggerCharacters":["<","{","."]}}}
        if method=="shutdown":self.shutdown=True;return None
        doc=params.get("textDocument",{});p=path_for(doc.get("uri",""))
        if p is None:return None
        if method=="textDocument/didOpen":self.open[p]=doc["text"];self.check()
        if method=="textDocument/didChange":self.open[p]=params["contentChanges"][-1]["text"];self.check()
        if method=="textDocument/didClose":
            self.open.pop(p,None);send({"method":"textDocument/publishDiagnostics","params":{"uri":p.as_uri(),"diagnostics":[]}});self.check()
        contract=self.contracts.get(p,"")
        if method=="textDocument/completion":
            fields=sorted(set(re.findall(r"\b([a-z][A-Za-z0-9_]*)\s*:",contract)))
            return [{"label":n,"kind":5,"detail":"Template field"} for n in fields]+[{"label":n,"kind":10,"detail":"HTML element"} for n in HTML_TAGS]
        if method=="textDocument/hover" and contract:
            return {"contents":{"kind":"plaintext","value":p.stem+" template\n"+contract}}
        return None


def main():
    s=Session()
    while (m:=receive()) is not None:
        if m["method"]=="exit":return 0 if s.shutdown else 1
        try:
            result=s.call(m["method"],m.get("params") or {})
            if "id" in m:send({"id":m["id"],"result":result})
        except (ValueError,TypeError,OSError,KeyError) as e:
            if "id" in m:send({"id":m["id"],"error":{"code":-32602,"message":str(e)}})
            else:send({"method":"window/logMessage","params":{"type":1,"message":str(e)}})
    return 0
if __name__=="__main__":sys.exit(main())
