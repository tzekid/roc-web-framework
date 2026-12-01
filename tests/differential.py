#!/usr/bin/env python3
"""Differential HTTP/1.1 and H1-vs-H2 protocol conformance suite.

Exercises strictly valid, ordinary RFC 9110 / 9112 / 9113 HTTP traffic (no malformed
traffic or vulnerability-research payloads):
1. Wire-level HTTP/1.1 differential testing of identical generated request sequences
   against BOTH the owned compiled Roc framework (`examples/hello/main.roc`) and a
   standard Go `net/http` simple binary echo server:
   - Persistent keep-alive multi-request connections
   - Content-Length and Transfer-Encoding: chunked (varied chunk sizes, hex casing, empty chunked)
   - Valid RFC 9112 chunked trailers (with Trailer header)
   - Binary payloads (all 256 byte values 0x00..0xFF, NULs, CRLF/HTTP-marker bytes, 0 B..64 KiB)
   - Arbitrary TCP segmentation, byte-by-byte delivery (1 B/send, TCP_NODELAY), and pipelining
   - Expect: 100-continue with Content-Length and chunked+trailers
2. Independent client (Go stdlib `net/http` client) H1 vs H2 decoded equivalence across:
   - Plaintext HTTP/1.1, prior-knowledge HTTP/2 (`h2c`, sequential + concurrent multiplexed),
     TLS ALPN `http/1.1`, and TLS ALPN `h2` (sequential + concurrent multiplexed),
   - Including binary bodies, HTTP/1.1 & HTTP/2 request trailers, HEAD, 404, and gzip negotiation,
   - Cross-checked against both the compiled Roc framework and Go `net/http`.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WEB_CLI = ROOT / "web"
HELLO_APP = ROOT / "examples" / "hello" / "main.roc"


def native_tool_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    if platform.system() == "Darwin" and platform.machine().lower() in ("arm64", "aarch64"):
        hb = Path("/opt/homebrew/bin")
        if hb.is_dir():
            env["PATH"] = str(hb) + os.pathsep + env.get("PATH", "")
    if extra:
        env.update(extra)
    return env

# ---------------------------------------------------------------------------
# Self-contained Go stdlib oracle server & independent H1/H2 client
# ---------------------------------------------------------------------------

GO_TOOL_SOURCE = r"""package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func runServer(certPath, keyPath string, maxBody int64) error {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		if r.Body != nil {
			data, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
			_ = r.Body.Close()
			if err != nil {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusBadRequest)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte("Bad Request"))
				}
				return
			}
			if int64(len(data)) > maxBody {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte("Payload Too Large"))
				}
				return
			}
			body = data
		}

		target := r.URL.RequestURI()
		var status int
		var ct string
		var out []byte
		switch {
		case r.Method == http.MethodGet && target == "/":
			status = http.StatusOK
			ct = "text/plain; charset=utf-8"
			out = []byte("Hello from Roc!")
		case r.Method == http.MethodPost && target == "/echo":
			status = http.StatusOK
			ct = "application/octet-stream"
			out = body
		default:
			status = http.StatusNotFound
			ct = "text/plain; charset=utf-8"
			out = []byte("Not found")
		}

		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Length", strconv.Itoa(len(out)))
		w.WriteHeader(status)
		if r.Method != http.MethodHead && len(out) > 0 {
			_, _ = w.Write(out)
		}
	})

	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	if certPath != "" {
		protocols.SetHTTP2(true)
	} else {
		protocols.SetUnencryptedHTTP2(true)
	}

	srv := &http.Server{
		Handler:           handler,
		Protocols:         protocols,
		ReadHeaderTimeout: 15 * time.Second,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	port := ln.Addr().(*net.TCPAddr).Port

	var serveLn net.Listener = ln
	if certPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			_ = ln.Close()
			return err
		}
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
			MinVersion:   tls.VersionTLS12,
		}
		serveLn = tls.NewListener(ln, tlsCfg)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	fmt.Printf("LISTEN %d\n", port)
	_ = os.Stdout.Sync()

	err = srv.Serve(serveLn)
	if err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

type ClientReqSpec struct {
	ID             string      `json:"id"`
	Method         string      `json:"method"`
	Target         string      `json:"target"`
	Headers        [][2]string `json:"headers"`
	BodyB64        string      `json:"body_b64"`
	Chunked        bool        `json:"chunked"`
	Trailers       [][2]string `json:"trailers"`
	AcceptEncoding string      `json:"accept_encoding"`
}

type ClientBatchSpec struct {
	BaseURL    string          `json:"base_url"`
	Mode       string          `json:"mode"` // h1 | h2c | tls_h1 | tls_h2
	CACert     string          `json:"ca_cert"`
	Concurrent bool            `json:"concurrent"`
	Requests   []ClientReqSpec `json:"requests"`
}

type ClientRespResult struct {
	ID                  string `json:"id"`
	Status              int    `json:"status"`
	Proto               string `json:"proto"`
	ContentType         string `json:"content_type"`
	WireContentEncoding string `json:"wire_content_encoding"`
	BodyLen             int    `json:"body_len"`
	BodySHA256          string `json:"body_sha256"`
	BodyB64             string `json:"body_b64"`
	Error               string `json:"error,omitempty"`
}

type trailerBody struct {
	r        *bytes.Reader
	req      *http.Request
	trailers [][2]string
	setOnce  bool
}

func (tb *trailerBody) Read(p []byte) (int, error) {
	n, err := tb.r.Read(p)
	if err == io.EOF && !tb.setOnce {
		tb.setOnce = true
		for _, kv := range tb.trailers {
			tb.req.Trailer.Set(kv[0], kv[1])
		}
	}
	return n, err
}

func (tb *trailerBody) Close() error { return nil }

func runClient() error {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	var spec ClientBatchSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return err
	}

	protocols := new(http.Protocols)
	var tlsCfg *tls.Config
	if spec.CACert != "" {
		pemBytes, err := os.ReadFile(spec.CACert)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return fmt.Errorf("failed to parse CA cert")
		}
		tlsCfg = &tls.Config{
			RootCAs:    pool,
			ServerName: "localhost",
			MinVersion: tls.VersionTLS12,
		}
	}

	switch spec.Mode {
	case "h1":
		protocols.SetHTTP1(true)
	case "h2c":
		protocols.SetUnencryptedHTTP2(true)
	case "tls_h1":
		protocols.SetHTTP1(true)
		if tlsCfg != nil {
			tlsCfg.NextProtos = []string{"http/1.1"}
		}
	case "tls_h2":
		protocols.SetHTTP2(true)
		if tlsCfg != nil {
			tlsCfg.NextProtos = []string{"h2"}
		}
	default:
		return fmt.Errorf("unsupported mode: %s", spec.Mode)
	}

	tr := &http.Transport{
		Protocols:          protocols,
		TLSClientConfig:    tlsCfg,
		DisableCompression: true,
		MaxIdleConns:       16,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:    30 * time.Second,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   20 * time.Second,
	}

	execOne := func(item ClientReqSpec) ClientRespResult {
		res := ClientRespResult{ID: item.ID}
		bodyBytes, err := base64.StdEncoding.DecodeString(item.BodyB64)
		if err != nil {
			res.Error = err.Error()
			return res
		}

		url := strings.TrimRight(spec.BaseURL, "/") + item.Target
		var req *http.Request
		useStreaming := item.Chunked || len(item.Trailers) > 0
		if useStreaming {
			tb := &trailerBody{r: bytes.NewReader(bodyBytes), trailers: item.Trailers}
			req, err = http.NewRequest(item.Method, url, tb)
			if err != nil {
				res.Error = err.Error()
				return res
			}
			tb.req = req
			req.ContentLength = -1
			if len(item.Trailers) > 0 {
				req.Trailer = make(http.Header, len(item.Trailers))
				for _, kv := range item.Trailers {
					req.Trailer[http.CanonicalHeaderKey(kv[0])] = nil
				}
			}
		} else if len(bodyBytes) > 0 || item.Method == http.MethodPost || item.Method == http.MethodPut {
			req, err = http.NewRequest(item.Method, url, bytes.NewReader(bodyBytes))
			if err != nil {
				res.Error = err.Error()
				return res
			}
			req.ContentLength = int64(len(bodyBytes))
		} else {
			req, err = http.NewRequest(item.Method, url, nil)
			if err != nil {
				res.Error = err.Error()
				return res
			}
		}

		for _, kv := range item.Headers {
			req.Header.Add(kv[0], kv[1])
		}
		if item.AcceptEncoding != "" {
			req.Header.Set("Accept-Encoding", item.AcceptEncoding)
		} else {
			req.Header.Set("Accept-Encoding", "identity")
		}

		resp, err := client.Do(req)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		defer resp.Body.Close()

		wireBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			res.Error = err.Error()
			return res
		}

		wireEnc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
		decoded := wireBytes
		if wireEnc == "gzip" && item.Method != http.MethodHead && len(wireBytes) > 0 {
			gz, err := gzip.NewReader(bytes.NewReader(wireBytes))
			if err != nil {
				res.Error = fmt.Sprintf("gzip open: %v", err)
				return res
			}
			decoded, err = io.ReadAll(gz)
			_ = gz.Close()
			if err != nil {
				res.Error = fmt.Sprintf("gzip read: %v", err)
				return res
			}
		}

		sum := sha256.Sum256(decoded)
		res.Status = resp.StatusCode
		res.Proto = resp.Proto
		res.ContentType = strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
		res.WireContentEncoding = wireEnc
		res.BodyLen = len(decoded)
		res.BodySHA256 = hex.EncodeToString(sum[:])
		res.BodyB64 = base64.StdEncoding.EncodeToString(decoded)
		return res
	}

	results := make([]ClientRespResult, len(spec.Requests))
	if spec.Concurrent {
		var wg sync.WaitGroup
		for i, item := range spec.Requests {
			wg.Add(1)
			go func(idx int, reqSpec ClientReqSpec) {
				defer wg.Done()
				results[idx] = execOne(reqSpec)
			}(i, item)
		}
		wg.Wait()
	} else {
		for i, item := range spec.Requests {
			results[i] = execOne(item)
		}
	}

	enc := json.NewEncoder(os.Stdout)
	return enc.Encode(results)
}

func main() {
	mode := flag.String("mode", "server", "server or client")
	cert := flag.String("cert", "", "TLS certificate PEM")
	key := flag.String("key", "", "TLS key PEM")
	maxBody := flag.Int64("max-body", 1024*1024, "max body bytes")
	flag.Parse()

	var err error
	switch *mode {
	case "server":
		err = runServer(*cert, *key, *maxBody)
	case "client":
		err = runClient()
	default:
		err = fmt.Errorf("unknown mode %q", *mode)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "oracle error: %v\n", err)
		os.Exit(1)
	}
}
"""


# ---------------------------------------------------------------------------
# Process lifecycle helpers
# ---------------------------------------------------------------------------


class ManagedServer:
    def __init__(self, argv: list[str], *, env_extra: dict[str, str] | None = None, name: str = "server") -> None:
        self.name = name
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        self.proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        self._stderr_lines: list[str] = []
        threading.Thread(target=self._drain_stderr, daemon=True).start()
        self.port = self._read_port()

    def _drain_stderr(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self._stderr_lines.append(line.rstrip("\r\n"))

    def _read_port(self) -> int:
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if not line:
            rc = self.proc.wait(timeout=5)
            raise RuntimeError(f"{self.name} exited before LISTEN (rc={rc}):\n" + "\n".join(self._stderr_lines[-30:]))
        text = line.strip()
        if not text.startswith("LISTEN "):
            raise RuntimeError(f"{self.name} emitted {text!r} instead of LISTEN <port>")
        return int(text.split()[1])

    def stop(self) -> int:
        if self.proc.poll() is None:
            self.proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
        try:
            rc = self.proc.wait(timeout=12)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait()
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()
        return rc


# ---------------------------------------------------------------------------
# Raw HTTP/1.1 wire encoder + independent RFC 9112 response decoder
# ---------------------------------------------------------------------------


@dataclass
class WireRequest:
    method: str
    target: str
    body: bytes = b""
    headers: list[tuple[str, str]] = field(default_factory=list)
    chunked: bool = False
    chunk_sizes: list[int] | None = None
    upper_hex: bool = False
    trailers: list[tuple[str, str]] = field(default_factory=list)
    expect_100: bool = False
    close: bool = False


@dataclass
class DecodedH1Response:
    status: int
    content_type: str
    body: bytes
    saw_100_continue: bool
    connection: str


def encode_chunked_body(body: bytes, chunk_sizes: list[int] | None, upper_hex: bool, trailers: list[tuple[str, str]]) -> bytes:
    out = bytearray()
    pos = 0
    if body:
        sizes = chunk_sizes if chunk_sizes else [len(body)]
        idx = 0
        while pos < len(body):
            sz = sizes[idx] if idx < len(sizes) else (len(body) - pos)
            idx += 1
            if sz <= 0:
                sz = 1
            piece = body[pos : pos + sz]
            pos += len(piece)
            fmt = f"{len(piece):X}\r\n" if upper_hex else f"{len(piece):x}\r\n"
            out.extend(fmt.encode("ascii"))
            out.extend(piece)
            out.extend(b"\r\n")
    out.extend(b"0\r\n")
    for name, value in trailers:
        out.extend(f"{name}: {value}\r\n".encode("ascii"))
    out.extend(b"\r\n")
    return bytes(out)


def encode_wire_request(req: WireRequest) -> tuple[bytes, bytes]:
    """Return (head_bytes, body_wire_bytes) for a valid RFC 9112 HTTP/1.1 request."""
    hdrs: list[tuple[str, str]] = [("Host", "localhost"), ("Accept-Encoding", "identity")]
    hdrs.extend(req.headers)
    if req.expect_100:
        hdrs.append(("Expect", "100-continue"))
    if req.chunked:
        hdrs.append(("Transfer-Encoding", "chunked"))
        if req.trailers:
            hdrs.append(("Trailer", ", ".join(k for k, _ in req.trailers)))
        body_wire = encode_chunked_body(req.body, req.chunk_sizes, req.upper_hex, req.trailers)
    else:
        if req.method in ("POST", "PUT") or len(req.body) > 0:
            hdrs.append(("Content-Length", str(len(req.body))))
        body_wire = req.body
    if req.close:
        hdrs.append(("Connection", "close"))
    else:
        hdrs.append(("Connection", "keep-alive"))

    head = bytearray(f"{req.method} {req.target} HTTP/1.1\r\n".encode("ascii"))
    for k, v in hdrs:
        head.extend(f"{k}: {v}\r\n".encode("ascii"))
    head.extend(b"\r\n")
    return bytes(head), body_wire


class RawH1Stream:
    """Independent RFC 9112 response reader for keep-alive and pipelined TCP streams."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buf = bytearray()

    def _fill(self) -> bool:
        chunk = self.sock.recv(65536)
        if not chunk:
            return False
        self.buf.extend(chunk)
        return True

    def _read_until(self, delim: bytes) -> bytes:
        while True:
            idx = self.buf.find(delim)
            if idx != -1:
                out = bytes(self.buf[:idx])
                del self.buf[: idx + len(delim)]
                return out
            if not self._fill():
                raise EOFError(f"EOF waiting for {delim!r}; buffered={bytes(self.buf[:120])!r}")

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            if not self._fill():
                raise EOFError(f"EOF reading {n} bytes; got {len(self.buf)}")
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_interim_100(self) -> None:
        raw_head = self._read_until(b"\r\n\r\n")
        first = raw_head.split(b"\r\n", 1)[0].decode("latin-1")
        parts = first.split(" ", 2)
        assert parts[0] == "HTTP/1.1" and int(parts[1]) == 100, f"Expected 100 Continue, got {first!r}"

    def read_response(self, req_method: str, *, saw_100: bool = False) -> DecodedH1Response:
        while True:
            raw_head = self._read_until(b"\r\n\r\n")
            lines = raw_head.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ", 2)
            assert parts[0].startswith("HTTP/1."), f"Invalid HTTP status line: {lines[0]!r}"
            status = int(parts[1])
            if 100 <= status < 200:
                if status == 100:
                    saw_100 = True
                continue
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            no_body = req_method.upper() == "HEAD" or status in (204, 304)
            te = headers.get("transfer-encoding", "").lower()
            cl = headers.get("content-length")
            if no_body:
                body = b""
            elif "chunked" in te:
                chunks = bytearray()
                while True:
                    sz_line = self._read_until(b"\r\n").decode("ascii")
                    sz = int(sz_line.split(";", 1)[0].strip(), 16)
                    if sz == 0:
                        while self._read_until(b"\r\n") != b"":
                            pass
                        break
                    chunks.extend(self._read_exact(sz))
                    assert self._read_exact(2) == b"\r\n"
                body = bytes(chunks)
            elif cl is not None:
                body = self._read_exact(int(cl))
            else:
                while self._fill():
                    pass
                body = bytes(self.buf)
                self.buf.clear()

            return DecodedH1Response(
                status=status,
                content_type=headers.get("content-type", "").lower(),
                body=body,
                saw_100_continue=saw_100,
                connection=headers.get("connection", "").lower(),
            )

    def assert_clean_eof(self) -> None:
        assert len(self.buf) == 0, f"Unexpected trailing bytes after Connection: close: {bytes(self.buf[:64])!r}"
        self.sock.settimeout(3.0)
        tail = self.sock.recv(1024)
        assert tail == b"", f"Expected clean EOF after Connection: close, got {tail[:64]!r}"


def split_bytes(payload: bytes, mode: str, rng: random.Random) -> list[bytes]:
    if not payload:
        return []
    if mode == "whole":
        return [payload]
    if mode == "byte_by_byte":
        return [payload[i : i + 1] for i in range(len(payload))]
    # Segmented into randomized valid TCP write boundaries (1..64 bytes near framing, larger in big bodies)
    parts: list[bytes] = []
    pos = 0
    while pos < len(payload):
        step = rng.choice([1, 2, 3, 5, 7, 13, 29, 64, 257, 1024])
        parts.append(payload[pos : pos + step])
        pos += step
    return parts


def execute_wire_sequence(
    port: int,
    requests: list[WireRequest],
    *,
    delivery_mode: str,
    segment_plan: list[list[bytes]] | list[bytes],
) -> list[DecodedH1Response]:
    """Execute one generated HTTP/1.1 wire sequence against a server on 127.0.0.1:port."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=15.0)
    sock.settimeout(15.0)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    reader = RawH1Stream(sock)
    responses: list[DecodedH1Response] = []
    try:
        if delivery_mode in ("pipelined_burst", "pipelined_segmented"):
            # Write all pipelined requests concurrently with a reader thread so large responses
            # never deadlock TCP socket buffers on either server.
            err_box: list[BaseException] = []

            def writer() -> None:
                try:
                    for seg in segment_plan:  # type: ignore[union-attr]
                        assert isinstance(seg, bytes)
                        sock.sendall(seg)
                        if delivery_mode == "pipelined_segmented":
                            time.sleep(0.0002)
                except BaseException as exc:  # pragma: no cover
                    err_box.append(exc)

            t = threading.Thread(target=writer, daemon=True)
            t.start()
            for req in requests:
                responses.append(reader.read_response(req.method))
            t.join(timeout=15.0)
            assert not t.is_alive(), "Pipelined writer thread timed out"
            if err_box:
                raise err_box[0]
        else:
            # Sequential keep-alive (whole / segmented / byte_by_byte / expect_100)
            for idx, req in enumerate(requests):
                head, body_wire = encode_wire_request(req)
                if req.expect_100:
                    sock.sendall(head)
                    reader.read_interim_100()
                    for seg in segment_plan[idx]:  # type: ignore[index]
                        assert isinstance(seg, bytes)
                        sock.sendall(seg)
                    responses.append(reader.read_response(req.method, saw_100=True))
                else:
                    for seg in segment_plan[idx]:  # type: ignore[index]
                        assert isinstance(seg, bytes)
                        sock.sendall(seg)
                    responses.append(reader.read_response(req.method))

        if requests and requests[-1].close:
            reader.assert_clean_eof()
        return responses
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Deterministic valid ordinary sequence generator
# ---------------------------------------------------------------------------


def binary_payload(rng: random.Random, kind: str, max_len: int = 8192) -> bytes:
    if kind == "empty":
        return b""
    if kind == "single_nul":
        return b"\x00"
    if kind == "all_256":
        return bytes(range(256))
    if kind == "http_markers":
        return b"\x00\xffHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n0\r\n\r\n\xfe\x00GET / HTTP/1.1\r\n\r\n"
    if kind == "random_small":
        n = rng.randint(1, min(192, max_len))
        return rng.randbytes(n)
    if kind == "random_medium":
        n = rng.randint(257, max(258, min(4096, max_len)))
        return rng.randbytes(n)
    n = rng.randint(4097, max(4098, max_len))
    return rng.randbytes(n)


def build_wire_scenarios(seed: int, random_sequences: int) -> list[tuple[str, str, list[WireRequest], Any]]:
    rng = random.Random(seed)
    scenarios: list[tuple[str, str, list[WireRequest], Any]] = []

    def add_scenario(name: str, delivery_mode: str, reqs: list[WireRequest]) -> None:
        # Ensure final request closes connection cleanly for deterministic EOF verification.
        reqs[-1].close = True
        if delivery_mode == "pipelined_burst":
            wire = b"".join(head + body for head, body in (encode_wire_request(r) for r in reqs))
            plan: Any = [wire]
        elif delivery_mode == "pipelined_segmented":
            wire = b"".join(head + body for head, body in (encode_wire_request(r) for r in reqs))
            plan = split_bytes(wire, "segmented", rng)
        else:
            plan = []
            for r in reqs:
                head, body_wire = encode_wire_request(r)
                if r.expect_100:
                    plan.append(split_bytes(body_wire, "segmented", rng))
                else:
                    plan.append(split_bytes(head + body_wire, delivery_mode, rng))
        scenarios.append((name, delivery_mode, reqs, plan))

    # 1. Byte-by-byte keep-alive with binary Content-Length, chunked+trailers, HEAD, and GET
    p_all = bytes(range(256)) + b"\x00\r\n0\r\n\r\n\xff"
    p_chunk = b"\x00bin-chunk-A\r\n" + bytes(range(32)) + b"\r\n0\r\n\r\n\xfftail\x00"
    add_scenario(
        "curated_byte_by_byte_chunk_trailers_keepalive",
        "byte_by_byte",
        [
            WireRequest("GET", "/"),
            WireRequest("POST", "/echo", body=p_all, headers=[("X-Case", "b2b-cl")]),
            WireRequest(
                "POST",
                "/echo",
                body=p_chunk,
                chunked=True,
                chunk_sizes=[1, 7, 19, 13, 64],
                upper_hex=True,
                trailers=[
                    ("X-Checksum", hashlib.sha256(p_chunk).hexdigest()[:16]),
                    ("X-Seq", "3"),
                ],
                headers=[("X-Case", "  b2b-chunked-trailer\t")],
            ),
            WireRequest("HEAD", "/missing"),
            WireRequest("GET", "/"),
        ],
    )

    # 2. Pipelined burst (7 requests in one TCP flight including chunked+trailers and empty chunked+trailer)
    pipe_b1 = b"\x00\x01\x02pipe-cl\r\n\xff\xfe"
    pipe_b2 = bytes(range(256)) * 3 + b"\x00\r\n0\r\n\r\n"
    pipe_b3 = rng.randbytes(6144)
    pipe_reqs = [
        WireRequest("POST", "/echo", body=pipe_b1),
        WireRequest(
            "POST",
            "/echo",
            body=pipe_b2,
            chunked=True,
            chunk_sizes=[17, 128, 255, 512],
            upper_hex=False,
            trailers=[("X-Digest", hashlib.sha256(pipe_b2).hexdigest()[:16]), ("X-Part", "2")],
        ),
        WireRequest("GET", "/"),
        WireRequest("HEAD", "/not-found"),
        WireRequest("POST", "/echo", body=b"", chunked=True, trailers=[("X-Empty", "true")]),
        WireRequest("GET", "/missing?alpha=1&beta=two"),
        WireRequest("POST", "/echo", body=pipe_b3),
    ]
    add_scenario("curated_pipelined_burst_mixed", "pipelined_burst", pipe_reqs)

    # 3. Same pipelined mixed sequence delivered across randomized TCP segment boundaries
    pipe_reqs_seg = [
        WireRequest(
            r.method, r.target, r.body, list(r.headers), r.chunked,
            list(r.chunk_sizes) if r.chunk_sizes else None, r.upper_hex,
            list(r.trailers), r.expect_100, False,
        )
        for r in pipe_reqs
    ]
    add_scenario("curated_pipelined_segmented_mixed", "pipelined_segmented", pipe_reqs_seg)

    # 4. Expect: 100-continue over keep-alive (Content-Length + chunked with trailers)
    exp_b1 = bytes(range(256)) * 2
    exp_b2 = rng.randbytes(1537)
    add_scenario(
        "curated_expect_100_continue_keepalive",
        "segmented",
        [
            WireRequest("POST", "/echo", body=exp_b1, expect_100=True, headers=[("X-Expect", "cl")]),
            WireRequest(
                "POST",
                "/echo",
                body=exp_b2,
                chunked=True,
                chunk_sizes=[64, 300, 700, 1024],
                upper_hex=True,
                trailers=[("X-Expect-Trailer", "ok"), ("X-Len", str(len(exp_b2)))],
                expect_100=True,
            ),
            WireRequest("GET", "/"),
        ],
    )

    # 5. Large binary keep-alive (64 KiB Content-Length + 48 KiB multi-chunk with trailers)
    big_cl = bytes(((i * 131 + 17) & 0xFF) for i in range(65536))
    big_ch = bytes(((i * 73 + 29) & 0xFF) for i in range(49152))
    add_scenario(
        "curated_large_binary_keepalive_segmented",
        "segmented",
        [
            WireRequest("POST", "/echo", body=big_cl),
            WireRequest(
                "POST",
                "/echo",
                body=big_ch,
                chunked=True,
                chunk_sizes=[1024, 4096, 8192, 16384, 20000],
                trailers=[("X-Big-Sha", hashlib.sha256(big_ch).hexdigest()[:24])],
            ),
            WireRequest("GET", "/"),
        ],
    )

    # 6. Seeded randomized valid ordinary sequences
    modes = ["whole", "segmented", "pipelined_burst", "pipelined_segmented", "byte_by_byte"]
    for seq_idx in range(random_sequences):
        mode = modes[seq_idx % len(modes)]
        count = rng.randint(2, 5 if mode != "byte_by_byte" else 3)
        # Respect native/transport_h1.c 64 KiB pipelined leftover tail budget for pipelined bursts.
        max_body = 160 if mode == "byte_by_byte" else (2048 if mode.startswith("pipelined") else 12288)
        reqs: list[WireRequest] = []
        for req_idx in range(count):
            kind = rng.choice(["get_root", "post_echo", "post_echo", "post_echo", "get_404", "head_404", "put_404"])
            custom_hdrs = [
                (rng.choice(["X-Trace", "x-trace", "X-Seq-Id"]), f"s{seq_idx}-r{req_idx}"),
            ]
            if kind == "get_root":
                reqs.append(WireRequest("GET", "/", headers=custom_hdrs))
            elif kind == "get_404":
                reqs.append(WireRequest("GET", f"/missing/{seq_idx}/{req_idx}?k=v&n={req_idx}", headers=custom_hdrs))
            elif kind == "head_404":
                reqs.append(WireRequest("HEAD", f"/missing/{seq_idx}/{req_idx}", headers=custom_hdrs))
            elif kind == "put_404":
                b = binary_payload(rng, rng.choice(["empty", "random_small"]), max_len=min(256, max_body))
                reqs.append(WireRequest("PUT", "/echo", body=b, headers=custom_hdrs))
            else:
                bkind = rng.choice(["empty", "single_nul", "all_256", "http_markers", "random_small", "random_medium"])
                body = binary_payload(rng, bkind, max_len=max_body)[:max_body]
                chunked = rng.choice([False, True])
                trailers: list[tuple[str, str]] = []
                chunk_sizes: list[int] | None = None
                if chunked:
                    n_splits = rng.randint(1, 6)
                    chunk_sizes = [rng.randint(1, max(1, len(body) // n_splits + 1)) for _ in range(n_splits)]
                    if rng.choice([False, True]):
                        trailers = [
                            ("X-Checksum", hashlib.sha256(body).hexdigest()[:16]),
                            ("X-Count", str(len(body))),
                        ]
                reqs.append(
                    WireRequest(
                        "POST",
                        "/echo",
                        body=body,
                        headers=custom_hdrs,
                        chunked=chunked,
                        chunk_sizes=chunk_sizes,
                        upper_hex=rng.choice([False, True]),
                        trailers=trailers,
                    )
                )
        add_scenario(f"gen_seq_{seq_idx:02d}_{mode}", mode, reqs)

    return scenarios


# ---------------------------------------------------------------------------
# Independent Go client H1 vs H2 corpus
# ---------------------------------------------------------------------------


def build_h1_vs_h2_corpus(seed: int) -> list[dict[str, Any]]:
    rng = random.Random(seed ^ 0x5A5A5A5A)
    items: list[dict[str, Any]] = []

    def add(
        item_id: str,
        method: str,
        target: str,
        *,
        body: bytes = b"",
        headers: list[list[str]] | None = None,
        chunked: bool = False,
        trailers: list[list[str]] | None = None,
        accept_encoding: str = "identity",
    ) -> None:
        items.append(
            {
                "id": item_id,
                "method": method,
                "target": target,
                "headers": headers or [],
                "body_b64": base64.b64encode(body).decode("ascii"),
                "chunked": chunked,
                "trailers": trailers or [],
                "accept_encoding": accept_encoding,
            }
        )

    add("root_get", "GET", "/", headers=[["X-Test", "root"]])
    add("missing_get_query", "GET", "/missing?alpha=1&beta=two")
    add("missing_head", "HEAD", "/missing")
    add("put_404", "PUT", "/echo", body=b"ignored-on-404")
    add("echo_empty_cl", "POST", "/echo", body=b"")
    add("echo_empty_chunked_trailer", "POST", "/echo", body=b"", chunked=True, trailers=[["X-Empty", "1"]])
    add("echo_single_nul", "POST", "/echo", body=b"\x00")
    add("echo_all_256_cl", "POST", "/echo", body=bytes(range(256)))

    markers = b"\x00\xffHTTP/1.1 200 OK\r\n0\r\n\r\n\xfe\x00"
    add(
        "echo_markers_chunked_trailers",
        "POST",
        "/echo",
        body=markers,
        chunked=True,
        trailers=[["X-Checksum", hashlib.sha256(markers).hexdigest()[:16]], ["X-Kind", "markers"]],
    )

    large_cl = bytes(((i * 131 + 17) & 0xFF) for i in range(65536))
    add("echo_64k_binary_cl", "POST", "/echo", body=large_cl)

    large_tr = bytes(((i * 97 + 11) & 0xFF) for i in range(32768))
    add(
        "echo_32k_binary_trailers",
        "POST",
        "/echo",
        body=large_tr,
        chunked=True,
        trailers=[["X-Checksum", hashlib.sha256(large_tr).hexdigest()[:24]]],
    )

    # Negotiated gzip on >= 4 KiB payload: verifies H1 & H2 both decode identically to uncompressed reference.
    compressible = (b"roc-web-framework protocol parity binary\x00\x01\xff\n" * 128)
    add("echo_gzip_negotiated", "POST", "/echo", body=compressible, accept_encoding="gzip")

    for i in range(12):
        size = rng.choice([1, 17, 255, 1024, 4097, 16384])
        payload = rng.randbytes(size)
        use_chunk = (i % 2 == 1)
        tr = [["X-Sha", hashlib.sha256(payload).hexdigest()[:16]], ["X-Idx", str(i)]] if (i % 3 == 0) else []
        add(
            f"rand_echo_{i:02d}",
            "POST",
            "/echo",
            body=payload,
            headers=[["X-Req-Seq", str(i)], ["X-Multi", "a"], ["X-Multi", "b"]],
            chunked=use_chunk,
            trailers=tr,
        )

    return items


def run_go_client_batch(
    go_tool: Path,
    *,
    base_url: str,
    mode: str,
    requests: list[dict[str, Any]],
    ca_cert: Path | None = None,
    concurrent: bool = False,
) -> list[dict[str, Any]]:
    spec = {
        "base_url": base_url,
        "mode": mode,
        "ca_cert": str(ca_cert) if ca_cert else "",
        "concurrent": concurrent,
        "requests": requests,
    }
    proc = subprocess.run(
        [str(go_tool), "-mode=client"],
        input=json.dumps(spec),
        capture_output=True,
        text=True,
        timeout=60.0,
    )
    assert proc.returncode == 0, f"Go client ({mode}, concurrent={concurrent}) failed:\n{proc.stderr}"
    results = json.loads(proc.stdout)
    assert len(results) == len(requests), (len(results), len(requests))
    expected_proto = "HTTP/1.1" if mode in ("h1", "tls_h1") else "HTTP/2.0"
    for item in results:
        assert not item.get("error"), f"Client request error ({mode}, {item['id']}): {item['error']}"
        assert item["proto"] == expected_proto, f"Expected {expected_proto} for {mode}/{item['id']}, got {item['proto']}"
    return results


# ---------------------------------------------------------------------------
# Main suite runner
# ---------------------------------------------------------------------------


def generate_self_signed_cert(cert_path: Path, key_path: Path) -> None:
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-nodes",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        env=native_tool_env(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binary", type=Path, help="Prebuilt examples/hello binary (builds fresh if omitted)")
    ap.add_argument("--seed", type=int, default=20261201, help="Deterministic PRNG seed")
    ap.add_argument("--cases", type=int, default=25, help="Number of randomized wire H1 sequences (plus 5 curated)")
    ap.add_argument("--system-libs", action="store_true", help="Pass --system-libs when building examples/hello")
    args = ap.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="roc-diff-") as work_str:
        work = Path(work_str)

        # 1. Build or locate owned compiled framework binary (examples/hello/main.roc)
        if args.binary is not None:
            fw_bin = args.binary.resolve(strict=True)
        else:
            fw_bin = work / ("hello-fw.exe" if os.name == "nt" else "hello-fw")
            build_cmd = [sys.executable, str(WEB_CLI), "build", str(HELLO_APP), "-o", str(fw_bin)]
            if args.system_libs:
                build_cmd.append("--system-libs")
            subprocess.run(build_cmd, cwd=ROOT, env=native_tool_env(), check=True)

        # 2. Build self-contained Go stdlib net/http oracle server + independent H1/H2 client
        go_src = work / "oracle.go"
        go_src.write_text(GO_TOOL_SOURCE, encoding="utf-8")
        go_bin = work / ("oracle.exe" if os.name == "nt" else "oracle")
        subprocess.run(["go", "build", "-o", str(go_bin), str(go_src)], cwd=work, env=native_tool_env(), check=True)

        # 3. Generate ephemeral localhost TLS cert for ALPN http/1.1 & h2 tests
        cert_path = work / "localhost.crt"
        key_path = work / "localhost.key"
        generate_self_signed_cert(cert_path, key_path)

        # 4. Launch plaintext & TLS instances of BOTH servers
        fw_plain = ManagedServer([str(fw_bin)], env_extra={"ROC_WEB_PORT": "0"}, name="fw-plain")
        fw_tls = ManagedServer(
            [str(fw_bin)],
            env_extra={"ROC_WEB_PORT": "0", "ROC_WEB_CERT": str(cert_path), "ROC_WEB_KEY": str(key_path)},
            name="fw-tls",
        )
        go_plain = ManagedServer([str(go_bin), "-mode=server"], name="go-plain")
        go_tls = ManagedServer(
            [str(go_bin), "-mode=server", f"-cert={cert_path}", f"-key={key_path}"],
            name="go-tls",
        )

        try:
            # --- Part A: Wire-level HTTP/1.1 differential testing (Framework vs Go net/http) ---
            scenarios = build_wire_scenarios(args.seed, args.cases)
            total_wire_requests = 0
            mode_counts: dict[str, int] = {}

            for name, delivery_mode, reqs, plan in scenarios:
                res_fw = execute_wire_sequence(fw_plain.port, reqs, delivery_mode=delivery_mode, segment_plan=plan)
                res_go = execute_wire_sequence(go_plain.port, reqs, delivery_mode=delivery_mode, segment_plan=plan)
                assert len(res_fw) == len(res_go) == len(reqs), (name, len(res_fw), len(res_go), len(reqs))

                for idx, (req, r_fw, r_go) in enumerate(zip(reqs, res_fw, res_go)):
                    assert r_fw.status == r_go.status, (name, idx, req.method, req.target, r_fw.status, r_go.status)
                    assert r_fw.content_type == r_go.content_type, (
                        name, idx, r_fw.content_type, r_go.content_type,
                    )
                    assert r_fw.body == r_go.body, (
                        f"Body mismatch in {name}[{idx}] ({req.method} {req.target}, chunked={req.chunked}, "
                        f"trailers={len(req.trailers)}): fw={len(r_fw.body)}B vs go={len(r_go.body)}B"
                    )
                    if req.expect_100:
                        assert r_fw.saw_100_continue and r_go.saw_100_continue, (name, idx, r_fw, r_go)
                    if req.method == "POST" and req.target == "/echo":
                        assert r_fw.status == 200 and r_fw.body == req.body
                total_wire_requests += len(reqs)
                mode_counts[delivery_mode] = mode_counts.get(delivery_mode, 0) + 1

            # --- Part B: Independent Go client H1 vs H2 equivalence across 10 protocol runs ---
            corpus = build_h1_vs_h2_corpus(args.seed)
            runs: dict[str, list[dict[str, Any]]] = {
                "fw_h1": run_go_client_batch(go_bin, base_url=f"http://127.0.0.1:{fw_plain.port}", mode="h1", requests=corpus),
                "fw_h2c_seq": run_go_client_batch(go_bin, base_url=f"http://127.0.0.1:{fw_plain.port}", mode="h2c", requests=corpus),
                "fw_h2c_mux": run_go_client_batch(
                    go_bin, base_url=f"http://127.0.0.1:{fw_plain.port}", mode="h2c", requests=corpus, concurrent=True
                ),
                "fw_tls_h1": run_go_client_batch(
                    go_bin, base_url=f"https://127.0.0.1:{fw_tls.port}", mode="tls_h1", requests=corpus, ca_cert=cert_path
                ),
                "fw_tls_h2_seq": run_go_client_batch(
                    go_bin, base_url=f"https://127.0.0.1:{fw_tls.port}", mode="tls_h2", requests=corpus, ca_cert=cert_path
                ),
                "fw_tls_h2_mux": run_go_client_batch(
                    go_bin,
                    base_url=f"https://127.0.0.1:{fw_tls.port}",
                    mode="tls_h2",
                    requests=corpus,
                    ca_cert=cert_path,
                    concurrent=True,
                ),
                "go_h1": run_go_client_batch(go_bin, base_url=f"http://127.0.0.1:{go_plain.port}", mode="h1", requests=corpus),
                "go_h2c_mux": run_go_client_batch(
                    go_bin, base_url=f"http://127.0.0.1:{go_plain.port}", mode="h2c", requests=corpus, concurrent=True
                ),
                "go_tls_h1": run_go_client_batch(
                    go_bin, base_url=f"https://127.0.0.1:{go_tls.port}", mode="tls_h1", requests=corpus, ca_cert=cert_path
                ),
                "go_tls_h2_mux": run_go_client_batch(
                    go_bin,
                    base_url=f"https://127.0.0.1:{go_tls.port}",
                    mode="tls_h2",
                    requests=corpus,
                    ca_cert=cert_path,
                    concurrent=True,
                ),
            }

            baseline = runs["go_h1"]
            gzip_verified_modes: list[str] = []
            for run_name, results in runs.items():
                for idx, (ref, got) in enumerate(zip(baseline, results)):
                    assert got["id"] == ref["id"]
                    assert got["status"] == ref["status"], (run_name, got["id"], got["status"], ref["status"])
                    assert got["content_type"] == ref["content_type"], (
                        run_name, got["id"], got["content_type"], ref["content_type"],
                    )
                    assert got["body_len"] == ref["body_len"] and got["body_sha256"] == ref["body_sha256"], (
                        f"Decoded body mismatch in {run_name}/{got['id']}: "
                        f"got len={got['body_len']} sha={got['body_sha256']} vs ref len={ref['body_len']} sha={ref['body_sha256']}"
                    )
                    if run_name.startswith("fw_") and got["id"] == "echo_gzip_negotiated":
                        assert got["wire_content_encoding"] == "gzip", (run_name, got)
                        gzip_verified_modes.append(run_name)

            assert len(gzip_verified_modes) == 6, gzip_verified_modes
        finally:
            rcs = {
                "fw_plain": fw_plain.stop(),
                "fw_tls": fw_tls.stop(),
                "go_plain": go_plain.stop(),
                "go_tls": go_tls.stop(),
            }

        assert all(rc == 0 for rc in rcs.values()), f"Non-zero clean shutdown exit codes: {rcs}"

        summary = {
            "ok": True,
            "seed": args.seed,
            "wire_h1_sequences": len(scenarios),
            "wire_h1_requests": total_wire_requests,
            "wire_modes": mode_counts,
            "h1_vs_h2_corpus_requests": len(corpus),
            "protocol_runs_compared": len(runs),
            "gzip_verified_framework_modes": gzip_verified_modes,
            "shutdown_exit_codes": rcs,
        }
        print(
            "Differential HTTP/1.1 (framework vs Go net/http) and independent H1-vs-H2 equivalence passed: "
            + json.dumps(summary, sort_keys=True),
            flush=True,
        )
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
