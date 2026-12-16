"""
Sealer shards: one OS process per Logstash integration (listener port).

Python runs one thread of sealing per process, so throughput scales by adding
integrations (ports) in the UI: each one is a separate `python -m
integrity_verifier.sealer.shard` process with its own WAL/state, writing into the
shared local store.  A (source, partition) is claimed by the first shard that
receives it; other shards reject it, so two shards never seal the same partition.

Epochs span all partitions, so shards do not seal them; EpochAggregator (main
process) seals each epoch from the windows the shards wrote once the epoch is over.

    python -m integrity_verifier.sealer.shard --config <state_dir>/shard.json
"""

import argparse
import http.server
import json
import os
import secrets
import signal
import socketserver
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from integrity_verifier.sealer.config import SealerConfig
from integrity_verifier.sealer.epoch_manager import EpochManager, OpenEpochState
from integrity_verifier.sealer.config import VersionedConfigManager
from integrity_verifier.storage.local_store import LocalStore

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ----------------------------------------------------------------------------- shard process

class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128


class ShardHandler(http.server.BaseHTTPRequestHandler):
    MAX_BODY_BYTES = 256 * 1024 * 1024

    def _reply(self, code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._reply(200, {"status": "listening", "service": "SignaP sealer shard",
                          "shard": self.server.shard_id, "pid": os.getpid(),
                          "sealing": self.server.sealer.status(),
                          "timestamp": datetime.now(timezone.utc).isoformat()})

    def do_POST(self):
        from integrity_verifier.engine.ingestion_manager import LogstashHTTPHandler
        token = self.server.token
        if token:
            auth = self.headers.get("Authorization", "")
            given = auth[7:] if auth.startswith("Bearer ") else self.headers.get("X-SignaP-Token", "")
            if not secrets.compare_digest(str(given), str(token)):
                return self._reply(401, {"error": "Geçersiz veya eksik token"})
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > self.MAX_BODY_BYTES:
                return self._reply(413, {"error": "Batch çok büyük"})
            body = self.rfile.read(n) if n > 0 else b""
            try:
                events = LogstashHTTPHandler._parse_events(body)
            except ValueError as exc:
                return self._reply(400, {"error": f"JSON çözümlenemedi: {exc}"})
            res = self.server.sealer.ingest(events)
            if events and res["accepted"] == 0 and res["duplicates"] == 0:
                return self._reply(400, {"status": "rejected", **res})
            return self._reply(200, {"status": "sealed", **res})
        except Exception as exc:
            self.server.sealer.stats["last_error"] = str(exc)
            return self._reply(503, {"error": str(exc)})

    def log_message(self, format, *args):
        pass


def shard_main(config_path: str) -> None:
    from integrity_verifier.sealer.live import LiveSealer
    with open(config_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    with open(cfg["priv_key_path"]) as f:
        priv = f.read()
    with open(cfg["pub_key_path"]) as f:
        pub = f.read()
    sealer_cfg = SealerConfig(group_max_events=int(cfg.get("group_max_events", 50000)))
    sealer = LiveSealer(cfg["store_dir"], cfg["state_dir"], priv, pub, config=sealer_cfg,
                        seal_epochs=False, owner_id=cfg["shard_id"], owners_dir=cfg["owners_dir"])
    server = _Server((cfg.get("host", "0.0.0.0"), int(cfg["port"])), ShardHandler)
    server.sealer = sealer
    server.token = cfg.get("token") or ""
    server.shard_id = cfg["shard_id"]
    sealer.start()

    def _stop(signum, frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    parent = os.getppid()

    def _orphan_watch():  # the web server died without stopping us: exit instead of holding the port
        while True:
            time.sleep(2)
            if os.getppid() != parent:
                _stop(None, None)
                return

    threading.Thread(target=_orphan_watch, daemon=True).start()
    print(f"shard {cfg['shard_id']} pid={os.getpid()} port={cfg['port']} "
          f"replayed={sealer.replayed_on_start}", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        sealer.stop()
        server.server_close()


# ----------------------------------------------------------------------------- supervisor (main process)

class ShardSupervisor:
    """Starts/stops one shard process per Logstash integration and reads their status."""

    def __init__(self, store_dir: str, state_root: str, priv_key_path: str, pub_key_path: str,
                 group_max_events: int = 50000):
        self.store_dir = os.path.abspath(store_dir)
        self.state_root = os.path.abspath(state_root)
        self.owners_dir = os.path.join(self.state_root, "owners")
        self.priv_key_path = priv_key_path
        self.pub_key_path = pub_key_path
        self.group_max_events = group_max_events
        self._procs: Dict[str, subprocess.Popen] = {}
        self._ports: Dict[str, int] = {}
        self._lock = threading.RLock()
        os.makedirs(self.owners_dir, exist_ok=True)

    def start(self, integration: Dict[str, Any]) -> (bool, str):
        iid = integration["id"]
        self.stop(iid)
        state_dir = os.path.join(self.state_root, "shards", iid)
        os.makedirs(state_dir, exist_ok=True)
        cfg = {
            "shard_id": iid,
            "host": integration.get("listener_host", "0.0.0.0"),
            "port": int(integration.get("listener_port", 5044)),
            "token": integration.get("auth_token") or "",
            "store_dir": self.store_dir,
            "state_dir": state_dir,
            "owners_dir": self.owners_dir,
            "priv_key_path": self.priv_key_path,
            "pub_key_path": self.pub_key_path,
            "group_max_events": self.group_max_events,
        }
        cfg_path = os.path.join(state_dir, "shard.json")
        fd = os.open(cfg_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(cfg, f)
        log = open(os.path.join(state_dir, "shard.log"), "ab")
        env = dict(os.environ, PYTHONPATH=REPO_ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
        proc = subprocess.Popen([sys.executable, "-m", "integrity_verifier.sealer.shard", "--config", cfg_path],
                                cwd=REPO_ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        log.close()
        with self._lock:
            self._procs[iid] = proc
            self._ports[iid] = cfg["port"]
        for _ in range(100):  # wait until it listens (or dies)
            if proc.poll() is not None:
                return False, f"Mühürleme süreci başlamadı (çıkış kodu {proc.returncode}), bkz. {state_dir}/shard.log"
            if self.status(iid, timeout=0.3).get("status") == "listening":
                return True, f"Mühürleme süreci pid={proc.pid} port={cfg['port']}"
            time.sleep(0.1)
        return False, "Mühürleme süreci 10 sn içinde dinlemeye başlamadı"

    def stop(self, iid: str) -> None:
        with self._lock:
            proc = self._procs.pop(iid, None)
            self._ports.pop(iid, None)
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()

    def stop_all(self) -> None:
        for iid in list(self._procs):
            self.stop(iid)

    def release_partitions(self, iid: str) -> int:
        """Frees the (source, partition) claims of a deleted integration."""
        n = 0
        for fn in os.listdir(self.owners_dir):
            p = os.path.join(self.owners_dir, fn)
            try:
                with open(p) as f:
                    if f.read().strip() == iid:
                        os.remove(p)
                        n += 1
            except OSError:
                pass
        return n

    def is_running(self, iid: str) -> bool:
        proc = self._procs.get(iid)
        return bool(proc and proc.poll() is None)

    def status(self, iid: str, timeout: float = 1.0) -> Dict[str, Any]:
        port = self._ports.get(iid)
        if port is None:
            return {}
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=timeout) as r:
                return json.loads(r.read())
        except Exception as exc:
            return {"status": "unreachable", "error": str(exc)}

    def aggregate(self) -> Dict[str, Any]:
        out = {"enabled": True, "mode": "shards", "partitions": [], "shards": [],
               "stats": {"accepted": 0, "duplicates": 0, "gaps": 0, "rejected": 0, "batches": 0, "last_error": None},
               "sealed_groups": 0, "sealed_windows": 0, "sealed_epochs": 0}
        for iid in list(self._ports):
            st = self.status(iid)
            sealing = st.get("sealing") or {}
            out["shards"].append({"id": iid, "port": self._ports.get(iid), "pid": st.get("pid"),
                                  "status": st.get("status", "stopped")})
            for p in sealing.get("partitions", []):
                out["partitions"].append(dict(p, shard=iid))
            for k in ("accepted", "duplicates", "gaps", "rejected", "batches"):
                out["stats"][k] += int((sealing.get("stats") or {}).get(k, 0) or 0)
            err = (sealing.get("stats") or {}).get("last_error") or st.get("error")
            if err:
                out["stats"]["last_error"] = f"{iid}: {err}"
            out["sealed_groups"] += int(sealing.get("sealed_groups", 0) or 0)
            out["sealed_windows"] += int(sealing.get("sealed_windows", 0) or 0)
        out["partitions"].sort(key=lambda p: (p["source"], p["partition"]))
        return out


# ----------------------------------------------------------------------------- epoch aggregator (main process)

class EpochAggregator:
    """
    Seals cross-partition epochs from windows written by the shards.
    An epoch [start, end) is sealed once now >= end + grace, from every window whose
    start_time lies in it, ordered by (source, partition, window_index).
    """

    def __init__(self, store_dir: str, priv_pem: str, config: Optional[SealerConfig] = None,
                 trust_provider=None, grace_seconds: float = 420.0, clock=time.time):
        self.store = LocalStore(store_dir)
        self.config_manager = VersionedConfigManager(config or SealerConfig())
        self.em = EpochManager(self.store, priv_pem, self.config_manager, trust_provider, None)
        self.grace = grace_seconds
        self.clock = clock
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.sealed = 0
        self.last_error: Optional[str] = None

    def _windows_in(self, start: float, end: float) -> List[str]:
        roots = []
        s_iso = datetime.fromtimestamp(start, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        e_iso = datetime.fromtimestamp(end, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        for source, parts in sorted(self.store.list_sources().items()):
            for p in parts:
                p_dir = os.path.join(self.store.windows_dir, source, str(p))
                names = sorted(fn for fn in os.listdir(p_dir) if fn.endswith(".json") and not fn.startswith(".tmp_"))
                found = []
                for fn in reversed(names):  # newest first; stop once before the epoch
                    with open(os.path.join(p_dir, fn), encoding="utf-8") as f:
                        w = json.load(f)
                    if w["start_time"] < s_iso:
                        break
                    if w["start_time"] < e_iso:
                        found.append((w["window_index"], w["window_root"]))
                roots.extend(r for _, r in sorted(found))
        return roots

    def tick(self) -> int:
        cfg = self.config_manager.active_config
        dur = cfg.epoch_duration_seconds
        now = self.clock()
        latest = self.store.get_latest_epoch()
        if latest is not None:
            idx = latest.epoch_index + 1
            start = datetime.strptime(latest.end_time, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        else:
            # first run: start with the last complete epoch, not with the beginning of time
            idx, start = 0, ((now - dur - self.grace) // dur) * dur
        n = 0
        while start + dur + self.grace <= now:
            self.em._open_epoch = OpenEpochState(epoch_index=idx, start_time_seconds=start,
                                                 end_time_seconds=start + dur,
                                                 window_roots=self._windows_in(start, start + dur))
            self.em._seal_open_epoch()
            idx, start, n = idx + 1, start + dur, n + 1
        self.sealed += n
        return n

    def start(self, interval: float = 30.0) -> None:
        def loop():
            while not self._stop.wait(interval):
                try:
                    self.tick()
                    self.last_error = None
                except Exception as exc:
                    self.last_error = str(exc)
        self._thread = threading.Thread(target=loop, daemon=True, name="EpochAggregator")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    shard_main(ap.parse_args().config)


def migrate_inprocess_state(old_state_dir: str, store_dir: str, priv_pem: str, pub_pem: str) -> Optional[str]:
    """
    Earlier versions sealed inside the web server (one LiveSealer, state in data/live_sealer).
    Before shards take over, replay that WAL, close every open group/window at its own
    boundary and move the old state aside, so no acknowledged event stays unsealed.
    """
    state_file = os.path.join(old_state_dir, "live_sealer_state.json")
    if not os.path.exists(state_file):
        return None
    from integrity_verifier.sealer.live import LiveSealer
    s = LiveSealer(store_dir, old_state_dir, priv_pem, pub_pem)
    wm = s.service.window_manager
    closed = 0
    for (src, part), st in list(wm._open_windows.items()):
        for w in wm.check_and_seal_windows(src, part, st.end_time_seconds, s.service.config):
            s.service.epoch_manager.record_sealed_window(w)
            closed += 1
    s.stop()
    target = old_state_dir.rstrip("/") + ".migrated-" + time.strftime("%Y%m%d%H%M%S")
    os.rename(old_state_dir, target)
    return f"{closed} açık pencere kapatıldı, eski durum {target} dizinine taşındı"
