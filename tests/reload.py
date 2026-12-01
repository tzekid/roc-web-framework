"""Rebuild a running Roc application and keep the last working generation."""
import argparse
import http.client
import os
from pathlib import Path
import queue
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT=Path(__file__).resolve().parents[1]
def main(system_libs):
    with tempfile.TemporaryDirectory() as work:
        app=Path(work)/"app"
        subprocess.run([sys.executable,ROOT/"web","new",app],check=True)
        cmd=[sys.executable,ROOT/"web","dev",app/"main.roc","-o",Path(work)/"server"]
        if system_libs:cmd.append("--system-libs")
        p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name=="nt" else 0,env={**os.environ,"ROC_WEB_PORT":"0"})
        lines=queue.Queue();tail=[]
        def read():
            for line in p.stdout:
                tail.append(line.rstrip());del tail[:-40];lines.put(line)
            lines.put("")
        threading.Thread(target=read,daemon=True).start()
        def until(prefix,timeout=120):
            deadline=time.monotonic()+timeout
            while time.monotonic()<deadline:
                try:line=lines.get(timeout=.5)
                except queue.Empty:continue
                if line.startswith(prefix):return line
                if line=="":break
            raise AssertionError((prefix,tail))
        try:
            port=int(until("LISTEN ",300).split()[1])
            def get():
                c=http.client.HTTPConnection("127.0.0.1",port,timeout=5);c.request("GET","/")
                r=c.getresponse();data=r.read();c.close();assert r.status==200;return data
            original=(app/"main.roc").read_text()
            assert get()==b"Hello from Roc!"
            (app/"main.roc").write_text(original.replace("Hello from Roc!","Another generation"))
            until("Reload ready:")
            assert get()==b"Another generation",tail
            (app/"main.roc").write_text(original.replace("Hello from Roc!","Unfinished").replace("Ok(\"Unfinished\")","undefined_value"))
            until("Build failed, previous generation still serves")
            assert get()==b"Another generation"
            (app/"main.roc").write_text(original)
            until("Reload ready:")
            assert get()==b"Hello from Roc!"
            assert sum(s.startswith("LISTEN ") for s in tail)==1
            print("A live listener served two generation swaps and retained the last good build.")
        finally:
            p.send_signal(signal.CTRL_BREAK_EVENT if os.name=="nt" else signal.SIGTERM)
            try:p.wait(timeout=20)
            except subprocess.TimeoutExpired:p.kill();p.wait()

if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--system-libs",action="store_true");main(ap.parse_args().system_libs)
