"""Run a compiled Roc application over a real listener and verify its contract."""
import concurrent.futures
import http.client
import os
from pathlib import Path
import queue
import signal
import subprocess
import sys
import threading

def listener(binary, **options):
    env = {**os.environ, "ROC_WEB_PORT": "0", **options}
    proc = subprocess.Popen([str(Path(binary).resolve())], env=env, stdout=subprocess.PIPE,
                            text=True, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name=="nt" else 0)
    lines = queue.Queue()
    def read():
        for line in proc.stdout:
            lines.put(line)
        lines.put("")
    threading.Thread(target=read,daemon=True).start()
    try:
        while True:
            line = lines.get(timeout=20)
            if not line:
                raise RuntimeError(f"server exited before listening ({proc.poll()})")
            if line.startswith("LISTEN "):
                return proc, int(line.split()[1])
    except BaseException:
        proc.kill()
        proc.wait()
        raise

def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
    try:
        return proc.wait(timeout=12)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise

def verify(exe):
    proc, port = listener(exe)
    def exchange(i):
        c = http.client.HTTPConnection("127.0.0.1",port,timeout=10)
        try:
            c.request("GET","/")
            r=c.getresponse()
            assert (r.status,r.read())==(200,b"Hello from Roc!")
            data=bytes(range(256))*23+i.to_bytes(4,"big")
            c.request("POST","/echo",data)
            r=c.getresponse()
            assert r.status==200 and r.read()==data
            c.request("GET","/missing")
            r=c.getresponse()
            assert (r.status,r.read())==(404,b"Not found")
        finally:
            c.close()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(exchange,range(40)))
    finally:
        assert stop(proc)==0
    print("Roc lifecycle, concurrent HTTP, keep-alive and binary echo passed.")

if __name__=="__main__":
    verify(sys.argv[1])
