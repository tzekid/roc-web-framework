"""Use the native asset path with range, validators, negotiated encoding and metrics."""
import gzip
import http.client
from pathlib import Path
import tempfile
import sys
from http_app import listener,stop


def verify(exe):
    with tempfile.TemporaryDirectory() as work:
        root=Path(work)/"public";root.mkdir()
        data=(b"persistent state changes\n"*4096)+bytes(range(256))
        (root/"sample.txt").write_bytes(data)
        proc,port=listener(exe,ROC_WEB_PUBLIC=str(root),ROC_WEB_METRICS="/metrics",ROC_WEB_DB=str(Path(work)/"app.db"),APPROVALS_EDITOR_AUTH="test-editor",APPROVALS_READER_AUTH="test-reader")
        def fetch(path="/assets/sample.txt",method="GET",**headers):
            c=http.client.HTTPConnection("127.0.0.1",port,timeout=10)
            try:
                c.request(method,path,headers=headers)
                r=c.getresponse();return r.status,dict((k.lower(),v) for k,v in r.getheaders()),r.read()
            finally:c.close()
        try:
            status,h,body=fetch();assert status==200 and body==data and int(h["content-length"])==len(data)
            assert fetch(method="HEAD")[2]==b""
            code,_,b=fetch(**{"If-None-Match":h["etag"]});assert (code,b)==(304,b"")
            assert fetch(**{"If-Match":'"unrelated"'})[0]==412
            s,headers,b=fetch(Range="bytes=512-809",**{"Accept-Encoding":"gzip"});assert (s,b)==(206,data[512:810]);assert "content-encoding" not in headers
            assert fetch(Range="bytes=9999999-")[0]==416
            code,headers,b=fetch(**{"Accept-Encoding":"gzip"});assert code==200 and headers["content-encoding"]=="gzip" and gzip.decompress(b)==data
            assert "accept-encoding" in headers["vary"].lower()
            assert fetch(**{"Accept-Encoding":"identity;q=0,*;q=0"})[0]==406
            code,_,b=fetch("/metrics");assert code==200 and b"roc_web_terminations_total" in b and b"roc_web_transport_connections_high_water" in b and b.count(b"# EOF")==1
        finally:stop(proc)
        print("Native files, HEAD, conditional/range requests, gzip, 406 and metrics passed.")


if __name__=="__main__":verify(sys.argv[1])
