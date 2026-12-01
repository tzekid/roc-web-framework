"""End-to-end loopback conformance for the typed Feed cache fast hit path.

Proves against a compiled `bench/analytics/main.roc` binary on 127.0.0.1:
1. Warm shared projections hit the typed fast path (`fast_hits > 0`) and return
   identical SSE frames (`event`, `id`, `data`) to uncached (`shared=0`) streams.
2. Per-subscriber `allowed!` authorization executes on every transition even on
   warm fast hits (revoking one subscriber's token terminates only that stream).
3. Lagging subscribers hitting an already-cached batch after a newer commit get
   `has_more=true` (`Wake.Immediately`) and drain subsequent commits immediately.
4. Mid-stream client cancellation leaves surviving shared subscribers healthy.
5. `db.prune_events` invalidates cached batches and surfaces `gap` cleanly.
6. `db.restore` (`rotate_epoch=true`) invalidates cached batches and surfaces
   `reset` cleanly with the rotated epoch.
"""

import http.client
import json
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time

from http_app import listener, stop

AUTH = "Bearer feed-fast-hit-secret"


def http_json(port, method, path, payload=None, auth=AUTH):
    con = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        headers = {}
        if auth is not None:
            headers["Authorization"] = auth
        body = None
        if payload is not None:
            body = json.dumps(payload)
            headers["Content-Type"] = "application/json"
        con.request(method, path, body, headers)
        resp = con.getresponse()
        raw = resp.read()
        data = json.loads(raw) if raw.startswith(b"{") else raw.decode("utf-8", "replace")
        return resp.status, data
    finally:
        con.close()


def feed_stats(port):
    status, data = http_json(port, "GET", "/feed-stats")
    assert status == 200 and "ok" in data, (status, data)
    return data["ok"]


def post_command(port, cmd_id, value=1):
    status, data = http_json(
        port,
        "POST",
        "/commands",
        {"id": cmd_id, "action": "set_threshold", "target": "cpu", "value": value},
    )
    assert status == 200 and data.get("ok"), (status, data)
    return data


def post_ingest(port, batch_id, count=3):
    events = [
        {"seq": i + 1, "metric": "cpu_pct", "value": (i + 1) * 10, "ts_ns": 1_700_000_000 + i}
        for i in range(count)
    ]
    status, data = http_json(port, "POST", "/ingest", {"batch_id": batch_id, "events": events})
    assert status == 200 and data.get("ok"), (status, data)
    return data


class SseClient:
    def __init__(self, port, query="", protocol="--http1.1", auth=AUTH):
        url = f"http://127.0.0.1:{port}/events"
        if query:
            url += "?" + query
        cmd = [
            "curl",
            protocol,
            "--no-buffer",
            "--silent",
            "--show-error",
        ]
        if auth:
            cmd.extend(["-H", f"Authorization: {auth}"])
        cmd.append(url)
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.frames = queue.Queue()
        self.eof = threading.Event()
        self._thread = threading.Thread(target=self._read, daemon=True)
        self._thread.start()

    def _read(self):
        event, event_id, data = "", "", []
        try:
            for line in self.proc.stdout:
                line = line.rstrip("\r\n")
                if line.startswith("event: "):
                    event = line[7:]
                elif line.startswith("id: "):
                    event_id = line[4:]
                elif line.startswith("data: "):
                    data.append(line[6:])
                elif not line and data:
                    raw = "\n".join(data)
                    self.frames.put((event, event_id, json.loads(raw), raw))
                    event, event_id, data = "", "", []
        finally:
            self.eof.set()

    def next_frame(self, timeout=5.0):
        return self.frames.get(timeout=timeout)

    def wait_closed(self, timeout=5.0):
        assert self.eof.wait(timeout), "stream did not close in time"
        self.proc.wait(timeout=timeout)

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.communicate()
        self._thread.join(timeout=2)


def run_suite(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        db_path = root / "analytics.sqlite"
        bak_path = root / "analytics.bak.sqlite"
        server, port = listener(
            binary,
            ROC_WEB_DB=str(db_path),
            ROC_WEB_DB_SYNCHRONOUS="FULL",
            ANALYTICS_VIEWER_AUTH=AUTH,
        )
        try:
            # --- 0. Auth gate smoke check ---
            st, _ = http_json(port, "GET", "/events", auth=None)
            assert st == 401, st
            st, _ = http_json(port, "GET", "/events?sub_token=unknown-tok")
            assert st == 403, st

            # --- 1. Warm shared fast hits vs uncached reference stream (H1 + H2) ---
            ref = SseClient(port, "shared=0", "--http1.1")
            shared = [
                SseClient(port, "shared=1", "--http2-prior-knowledge" if i % 2 else "--http1.1")
                for i in range(24)
            ]
            try:
                ev, _, ready_ref, _ = ref.next_frame()
                assert ev == "ready", (ev, ready_ref)
                base_epoch = ready_ref["epoch"]
                base_rev = ready_ref["revision"]
                for s in shared:
                    sev, _, sready, _ = s.next_frame()
                    assert sev == "ready" and sready == ready_ref, (sev, sready, ready_ref)

                for i in range(6):
                    if i % 2 == 0:
                        w = post_command(port, f"warm-cmd-{i}", value=i + 1)
                    else:
                        w = post_ingest(port, f"warm-batch-{i}", count=4)
                    expected_rev = w["revision"]
                    r_ev, r_id, r_data, r_raw = ref.next_frame()
                    assert r_ev == "update" and r_data["revs"] == [expected_rev], (r_ev, r_data)
                    for idx, s in enumerate(shared):
                        s_ev, s_id, s_data, s_raw = s.next_frame()
                        assert (s_ev, s_id, s_raw) == (r_ev, r_id, r_raw), (
                            f"subscriber {idx} diverged from uncached reference: "
                            f"{(s_ev, s_id, s_raw)} != {(r_ev, r_id, r_raw)}"
                        )

                stats_after_warm = feed_stats(port)
                assert stats_after_warm["fast_hits"] >= 60, stats_after_warm
                assert stats_after_warm["hits"] >= stats_after_warm["fast_hits"], stats_after_warm
                assert stats_after_warm["stores"] <= 12, stats_after_warm
                print("PASS [1/6] warm shared fast hits match uncached reference:", stats_after_warm, flush=True)
            finally:
                ref.close()
                for s in shared:
                    s.close()

            # --- 2. Per-subscriber authorization re-checked on every fast-hit transition ---
            for tok in ("tok-keep", "tok-revoke"):
                st, body = http_json(port, "POST", "/tokens", {"token": tok, "active": 1})
                assert st == 200 and body.get("ok"), (st, body)

            keep = SseClient(port, "shared=1&sub_token=tok-keep")
            revoke = SseClient(port, "shared=1&sub_token=tok-revoke")
            try:
                assert keep.next_frame()[0] == "ready"
                assert revoke.next_frame()[0] == "ready"

                w1 = post_command(port, "auth-before-revoke", value=7)
                _, _, kd1, _ = keep.next_frame()
                _, _, rd1, _ = revoke.next_frame()
                assert kd1["revs"] == [w1["revision"]] and rd1["revs"] == [w1["revision"]]

                # Revoke tok-revoke while cache is warm
                st, body = http_json(port, "POST", "/tokens", {"token": "tok-revoke", "active": 0})
                assert st == 200 and body.get("ok"), (st, body)
                w2 = post_command(port, "auth-after-revoke", value=8)

                _, _, kd2, _ = keep.next_frame()
                assert kd2["revs"] == [w2["revision"]], kd2
                revoke.wait_closed(timeout=5.0)
                # Ensure revoked subscriber never received post-revocation revision
                while not revoke.frames.empty():
                    _, _, leftover, _ = revoke.frames.get_nowait()
                    assert w2["revision"] not in leftover.get("revs", []), leftover
                print("PASS [2/6] per-subscriber authorization enforced during warm fast hits", flush=True)
            finally:
                keep.close()
                revoke.close()

            # --- 3. has_more flip on cached immutable batch after a newer commit ---
            st, summary = http_json(port, "GET", "/summary")
            assert st == 200 and summary.get("ok"), (st, summary)
            cur_ep = summary["cursor"]["epoch"]
            cur_rev = summary["cursor"]["revision"]

            c1 = post_command(port, "has-more-1", value=11)
            assert c1["revision"] == cur_rev + 1

            # Populate cache entry for (cur_ep, cur_rev, limit=1) with has_more=false
            primer = SseClient(port, f"shared=1&after={cur_ep}:{cur_rev}&limit=1")
            try:
                assert primer.next_frame()[0] == "ready"
                ev, _, d1, _ = primer.next_frame()
                assert ev == "update" and d1["revs"] == [cur_rev + 1], (ev, d1)
            finally:
                primer.close()

            # Land a second commit BEFORE lagging reader connects -> cached batch must flip has_more=true
            c2 = post_command(port, "has-more-2", value=12)
            assert c2["revision"] == cur_rev + 2

            fast_before = feed_stats(port)["fast_hits"]
            t0 = time.monotonic()
            lagger = SseClient(port, f"shared=1&after={cur_ep}:{cur_rev}&limit=1")
            try:
                assert lagger.next_frame()[0] == "ready"
                ev1, _, ld1, _ = lagger.next_frame(timeout=3.0)
                ev2, _, ld2, _ = lagger.next_frame(timeout=3.0)
                elapsed = time.monotonic() - t0
                assert ev1 == "update" and ld1["revs"] == [cur_rev + 1], (ev1, ld1)
                assert ev2 == "update" and ld2["revs"] == [cur_rev + 2], (ev2, ld2)
                assert elapsed < 3.0, f"expected immediate has_more wake, took {elapsed:.2f}s"
            finally:
                lagger.close()
            fast_after = feed_stats(port)["fast_hits"]
            assert fast_after > fast_before, (fast_before, fast_after)
            print(f"PASS [3/6] has_more fast-hit catch-up delivered both batches in {elapsed*1000:.1f}ms", flush=True)

            # --- 4. Mid-stream cancellation leaves surviving shared streams healthy ---
            survivors = [SseClient(port, "shared=1") for _ in range(2)]
            doomed = [SseClient(port, "shared=1") for _ in range(2)]
            try:
                for s in survivors + doomed:
                    assert s.next_frame()[0] == "ready"
                for s in doomed:
                    s.close()
                for i in range(3):
                    w = post_command(port, f"cancel-survive-{i}", value=20 + i)
                    for s in survivors:
                        ev, _, payload, _ = s.next_frame()
                        assert ev == "update" and payload["revs"] == [w["revision"]], (ev, payload)
                print("PASS [4/6] mid-stream cancellation preserved healthy shared fan-out", flush=True)
            finally:
                for s in survivors + doomed:
                    s.close()

            # --- 5. Prune -> invalidation + gap transition ---
            # Take backup before prune so restore test can roll back to an earlier epoch/revision
            st, bak = http_json(port, "POST", "/admin/backup", {"path": str(bak_path)})
            assert st == 200 and bak.get("verified"), (st, bak)

            # Warm cache for cursor (base_epoch, base_rev, limit=64)
            warm_old = SseClient(port, f"shared=1&after={base_epoch}:{base_rev}&limit=64")
            try:
                assert warm_old.next_frame()[0] == "ready"
                ev, _, payload, _ = warm_old.next_frame()
                assert ev == "update" and base_rev + 1 in payload["revs"], (ev, payload)
            finally:
                warm_old.close()

            # Prune events before base_rev + 4 -> must invalidate cache and surface gap
            st_before_prune = feed_stats(port)
            st, pr = http_json(port, "POST", "/admin/prune", {"before_revision": base_rev + 4})
            assert st == 200 and pr.get("ok"), (st, pr)
            st_after_prune = feed_stats(port)
            assert st_after_prune["invalidations"] > st_before_prune["invalidations"], st_after_prune
            assert st_after_prune["invalidation_gen"] > st_before_prune["invalidation_gen"], st_after_prune

            gap_client = SseClient(port, f"shared=1&after={base_epoch}:{base_rev}&limit=64")
            try:
                assert gap_client.next_frame()[0] == "ready"
                ev, _, payload, _ = gap_client.next_frame()
                assert ev == "gap" and payload["status"] == "gap", (ev, payload)
                assert payload["min_available_revision"] >= base_rev + 4, payload
            finally:
                gap_client.close()
            print("PASS [5/6] prune invalidated cached projection and surfaced gap cleanly", flush=True)

            # --- 6. Restore with epoch rotation -> invalidation + reset transition ---
            # Warm cache again on current epoch
            st, summary2 = http_json(port, "GET", "/summary")
            old_ep = summary2["cursor"]["epoch"]
            old_rev = summary2["cursor"]["revision"]
            post_command(port, "pre-restore-cmd", value=99)
            warm_pre = SseClient(port, f"shared=1&after={old_ep}:{old_rev}&limit=64")
            try:
                assert warm_pre.next_frame()[0] == "ready"
                assert warm_pre.next_frame()[0] == "update"
            finally:
                warm_pre.close()
            st_before_restore = feed_stats(port)
            assert st_before_restore["entries"] >= 1, st_before_restore

            st, res = http_json(port, "POST", "/admin/restore", {"path": str(bak_path)})
            assert st == 200 and res.get("verified") and res["epoch"] != old_ep, (st, res)
            st_after_restore = feed_stats(port)
            assert st_after_restore["invalidations"] > st_before_restore["invalidations"], st_after_restore
            assert st_after_restore["invalidation_gen"] > st_before_restore["invalidation_gen"], st_after_restore

            reset_client = SseClient(port, f"shared=1&after={old_ep}:{old_rev}&limit=64")
            try:
                assert reset_client.next_frame()[0] == "ready"
                ev, _, payload, _ = reset_client.next_frame()
                assert ev == "reset" and payload["status"] == "reset", (ev, payload)
                assert payload["epoch"] == res["epoch"], (payload, res)
            finally:
                reset_client.close()
            print("PASS [6/6] restore invalidated cached projection and surfaced rotated-epoch reset", flush=True)
        finally:
            assert stop(server) == 0


if __name__ == "__main__":
    run_suite(Path(sys.argv[1]).resolve())
