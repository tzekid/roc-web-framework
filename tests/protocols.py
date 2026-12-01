"""Read the approval queue and stylesheet on concurrent streams over h2c and TLS."""
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile

import h2.config
import h2.connection
import h2.events

from approvals import EDITOR, READER
from http_app import listener, stop


def exercise(port, cert=None):
    stream = socket.create_connection(("127.0.0.1", port), timeout=12)
    scheme = "https" if cert else "http"
    if cert:
        tls = ssl.create_default_context(cafile=str(cert))
        tls.set_alpn_protocols(["h2"])
        stream = tls.wrap_socket(stream, server_hostname="localhost")
        assert stream.selected_alpn_protocol() == "h2"
    with stream:
        conn = h2.connection.H2Connection(config=h2.config.H2Configuration(header_encoding="utf-8"))
        conn.initiate_connection()
        paths = {1: "/", 3: "/style.css", 5: "/"}
        for sid, path in paths.items():
            headers = [(":method", "GET"), (":path", path), (":scheme", scheme), (":authority", "localhost")]
            if sid == 1: headers.append(("authorization", READER))
            conn.send_headers(sid, headers, end_stream=True)
        stream.sendall(conn.data_to_send())
        statuses, ended = {}, set()
        bodies = {key: bytearray() for key in paths}
        while ended != set(paths):
            data = stream.recv(65536)
            assert data, "connection ended with streams pending"
            for event in conn.receive_data(data):
                if isinstance(event, h2.events.ResponseReceived):
                    statuses[event.stream_id] = dict(event.headers)[":status"]
                elif isinstance(event, h2.events.DataReceived):
                    bodies[event.stream_id].extend(event.data)
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded):
                    ended.add(event.stream_id)
                elif isinstance(event, (h2.events.StreamReset, h2.events.ConnectionTerminated)):
                    raise AssertionError(event)
            pending = conn.data_to_send()
            if pending: stream.sendall(pending)
        assert statuses == {1: "200", 3: "200", 5: "401"}, statuses
        assert b'data-cursor=' in bodies[1] and b"{" in bodies[3]


def main(app):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        cert, key = root / "localhost.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", key,
                        "-out", cert, "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        env = {"ROC_WEB_DB": str(root / "queue.db"), "APPROVALS_EDITOR_AUTH": EDITOR, "APPROVALS_READER_AUTH": READER}
        for secured in (False, True):
            config = {"ROC_WEB_CERT": str(cert), "ROC_WEB_KEY": str(key)} if secured else {}
            proc, port = listener(app, **env, **config)
            try:
                exercise(port, cert if secured else None)
            finally:
                assert stop(proc) == 0
    print("Both HTTP/2 modes served concurrent authenticated, static and anonymous requests.")


if __name__ == "__main__":
    main(sys.argv[1])
