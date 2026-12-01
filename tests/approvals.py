"""Drive the approval form, protected attachment, replay and restart over HTTP."""
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
import http.client
from pathlib import Path
import re
import sys
import tempfile
import uuid
from http_app import listener, stop

EDITOR = "Basic ZWRpdG9yOnRlc3Q="
READER = "Basic cmVhZGVyOnRlc3Q="


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields={}
        self.cursor=None
    def handle_starttag(self,tag,attributes):
        props=dict(attributes)
        if tag=="input" and props.get("type")=="hidden":
            self.fields[props["name"]]=props["value"]
        if props.get("id")=="queue":
            self.cursor=props["data-cursor"]


def request(port,path,auth=None,method="GET",body=None,extra=None):
    con=http.client.HTTPConnection("127.0.0.1",port,timeout=10)
    headers=dict(extra or {})
    if auth is not None:headers["Authorization"]=auth
    try:
        con.request(method,path,body,headers)
        r=con.getresponse()
        return r.status,r.read(),dict((k.lower(),v) for k,v in r.getheaders())
    finally:con.close()


def form(fields,binary):
    boundary="form-"+uuid.uuid4().hex
    parts=[]
    for name,value in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    parts.extend([f'--{boundary}\r\nContent-Disposition: form-data; name="attachment"; filename="test.bin"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode(),binary,f'\r\n--{boundary}--\r\n'.encode()])
    return b"".join(parts),{"Content-Type":f"multipart/form-data; boundary={boundary}"}


def event(port,cursor):
    con=http.client.HTTPConnection("127.0.0.1",port,timeout=8)
    try:
        con.request("GET","/events",headers={"Authorization":READER,"Last-Event-ID":cursor})
        response=con.getresponse()
        assert response.status==200,response.status
        data=b""
        while not data.endswith(b"\n\n"):
            chunk=response.read(1);assert chunk,"early end of stream"
            data+=chunk
            assert len(data)<4096
        return data
    finally:con.close()


def verify(exe):
    with tempfile.TemporaryDirectory() as work:
        options={"ROC_WEB_DB":str(Path(work)/"approval.db"),"APPROVALS_EDITOR_AUTH":EDITOR,"APPROVALS_READER_AUTH":READER}
        proc,port=listener(exe,**options)
        try:
            assert request(port,"/")[0]==401
            status,html,_=request(port,"/",EDITOR)
            assert status==200,(status,html)
            page=Page();page.feed(html.decode());assert page.cursor and page.fields["csrf"]
            data=bytes(range(256))*20
            def submit(title,auth=EDITOR,**override):
                b,h=form({**page.fields,"title":title,**override},data)
                return request(port,"/approvals",auth,"POST",b,h)[0]
            assert submit("private",READER)==403
            assert submit("private",csrf="missing")==403
            assert submit("")==422
            with ThreadPoolExecutor(max_workers=1) as pool:
                waiting=pool.submit(event,port,page.cursor)
                # Wait until an independent subscriber observes the durable commit.
                # Drop the submitting connection before the client consumes its response.
                lost=http.client.HTTPConnection("127.0.0.1",port,timeout=10)
                body,headers=form({**page.fields,"title":"App <review>"},data)
                try:
                    lost.request("POST","/approvals",body,{**headers,"Authorization":EDITOR})
                    delivered=waiting.result(timeout=12)
                finally:lost.close()
            assert b"event: revision" in delivered and b"data: ok" in delivered,delivered
            assert submit("App <review>")==303
            assert submit("Changed command")==409
            url="/attachments/"+page.fields["key"]
            assert request(port,url,READER)[0]==403
            assert request(port,url,EDITOR)[:2]==(200,data)
            assert request(port,"/",READER)[1].count(b"App &lt;review&gt;")==1
        finally:stop(proc)
        proc,port=listener(exe,**options)
        try:
            assert request(port,url,EDITOR)[:2]==(200,data)
            replay=event(port,page.cursor)
            assert replay==delivered
        finally:stop(proc)
        print("Form validation, scoped access, lost-response retry, replay and persisted binary attachment passed.")


if __name__=="__main__":
    verify(sys.argv[1])
