"""Issue a certificate against a local Pebble CA and renew a short-lived certificate."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
from http_app import listener, stop

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]

def peer(fport):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.check_hostname=False;ctx.verify_mode=ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1",fport),timeout=10) as raw:
        with ctx.wrap_socket(raw,server_hostname="localhost") as tls:
            cert=tls.getpeercert(binary_form=True)
            tls.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            response=tls.recv(2048);assert response.startswith(b"HTTP/1.1 "),response
            return hashlib.sha256(cert).digest()

def verify(binary,pebble,source):
    with tempfile.TemporaryDirectory() as work:
        root=Path(work); certs=source/"test/certs";settings=json.loads((source/"test/config/pebble-config.json").read_text())
        directory,manage,challenge=port(),port(),port()
        cfg=settings["pebble"];cfg.update({"listenAddress":f"127.0.0.1:{directory}","managementListenAddress":f"127.0.0.1:{manage}","httpPort":challenge})
        cfg["profiles"]["test-short"]={"description":"local renewal","validityPeriod":15}
        conf=root/"ca.json";conf.write_text(json.dumps(settings))
        with (root/"ca.log").open("w") as ca_log:
            ca=subprocess.Popen([pebble,"-config",conf],cwd=source,stdout=ca_log,stderr=subprocess.STDOUT,env={**os.environ,"PEBBLE_VA_NOSLEEP":"1","PEBBLE_WFE_NONCEREJECT":"0"})
            try:
                for _ in range(150):
                    if ca.poll() is not None:raise RuntimeError((root/"ca.log").read_text()[-900:])
                    try:
                        with socket.create_connection(("127.0.0.1",directory),timeout=.1):break
                    except OSError:time.sleep(.05)
                env={"ROC_WEB_ACME_DIRECTORY":f"https://localhost:{directory}/dir","ROC_WEB_ACME_DOMAIN":"localhost","ROC_WEB_ACME_RECHECK_SECONDS":"1","ROC_WEB_ACME_PROFILE":"test-short","ROC_WEB_ACME_STATE":str(root/"state"),"ROC_WEB_ACME_CA":str(certs/"pebble.minica.pem"),"ROC_WEB_ACME_HTTP_PORT":str(challenge),"ROC_WEB_DB":str(root/"app.db"),"APPROVALS_EDITOR_AUTH":"test-editor","APPROVALS_READER_AUTH":"test-reader"}
                p,https=listener(binary,**env)
                try:first=peer(https)
                finally:stop(p)
                assert (root/"state"/"cert.pem").is_file() and (root/"state"/"key.pem").is_file()
                p,https=listener(binary,**env)
                try:
                    assert peer(https)==first
                    for _ in range(120):
                        renewed=peer(https)
                        if renewed!=first:break
                        time.sleep(.2)
                    else:raise AssertionError("certificate did not renew automatically")
                    first=renewed
                    newcert=root/"new.pem";newkey=root/"new.key"
                    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","2","-subj","/CN=rotation.local","-keyout",newkey,"-out",newcert],check=True,capture_output=True)
                    combined=root/"replacement.pem";combined.write_bytes(newcert.read_bytes()+newkey.read_bytes());combined.replace(root/"state"/"identity.pem")
                    for _ in range(40):
                        if peer(https)!=first:break
                        time.sleep(.15)
                    else:raise AssertionError("certificate did not rotate")
                finally:stop(p)
            except BaseException:
                ca_log.flush()
                for line in (root/"ca.log").read_text().splitlines():
                    if any(word in line.lower() for word in ("validation","challenge","error","invalid","failed")):
                        print(line, file=__import__("sys").stderr)
                raise
            finally:ca.terminate();ca.wait(timeout=10)
        print("HTTP-01 issuance, restart reuse, automatic renewal and live TLS key-pair rotation passed.")

if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("binary",type=Path);ap.add_argument("--pebble",type=Path,required=True);ap.add_argument("--pebble-source",type=Path,required=True)
    opt=ap.parse_args();verify(opt.binary.resolve(),opt.pebble.resolve(),opt.pebble_source.resolve())
