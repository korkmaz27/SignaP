"""Live sealing of Logstash-pushed events, end to end with the range verifier."""

import json
import os
import shutil
import tempfile
import unittest
import urllib.request
import urllib.error
from datetime import datetime, timezone

from integrity_verifier.core.crypto import generate_keypair
from integrity_verifier.engine.es_client import MockElasticsearchCluster
from integrity_verifier.engine.ingestion_manager import IngestionManager
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.sealer.live import LiveSealer, parse_event, IngestError
from integrity_verifier.storage.local_store import LocalStore

SRC = "logs-signap.panos-default"
T0 = 1797400800.0  # 2026-12-16T09:20:00Z, aligned to 5 minutes


def iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def make_events(partition, first, n, source=SRC):
    out = []
    for seq in range(first, first + n):
        out.append({
            "@timestamp": "2026-12-16T09:20:00Z",
            "integrity": {"source": f"{source}:{partition}", "seq": seq},
            "event": {"original": f"<14>Dec 16 09:20:00 fw-pa-0{partition} 1,TRAFFIC,end,seq={seq},10.0.0.{seq % 250}"},
        })
    return out


class TestLiveSealer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.priv, self.pub = generate_keypair("ecdsa-secp256r1-sha256")
        self.clock = Clock(T0 + 10)
        self.es = MockElasticsearchCluster()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sealer(self):
        return LiveSealer(os.path.join(self.tmp, "store"), os.path.join(self.tmp, "state"),
                          self.priv, self.pub, clock=self.clock)

    def push(self, sealer, events):
        res = sealer.ingest(events)
        for ev in events:  # the ES side of the same Logstash pipeline
            self.es.add_document(json.loads(json.dumps(ev)))
        return res

    def verify(self, partition=0, start=T0, end=T0 + 900):
        engine = RangeVerificationEngine(local_store=LocalStore(os.path.join(self.tmp, "store")),
                                         es_client=self.es, platform_pub_key_pem=self.pub)
        return engine.verify_range(source=SRC, partition=partition,
                                   requested_start_time=iso(start), requested_end_time=iso(end))

    def test_parse_event_variants(self):
        self.assertEqual(parse_event(make_events(3, 7, 1)[0])[:3], (SRC, 3, 7))
        ev = {"integrity": {"source": SRC, "partition": 2, "seq": "5"}, "event": {"original": "x"}}
        self.assertEqual(parse_event(ev), (SRC, 2, 5, "x"))
        with self.assertRaises(IngestError):
            parse_event({"integrity": {"source": SRC, "seq": 1}})
        with self.assertRaises(IngestError):
            parse_event({"integrity": {"source": "../etc:0", "seq": 1}, "event": {"original": "x"}})

    def test_seal_verify_and_detect_tamper(self):
        s = self.sealer()
        for i in range(5):
            self.clock.t = T0 + 10 + i * 60
            self.assertEqual(self.push(s, make_events(0, i * 1000, 1000))["accepted"], 1000)
        self.clock.t = T0 + 620  # two windows later, no traffic: timer closes windows
        s.tick()
        res = self.verify(end=T0 + 600)
        self.assertEqual(res.status, "DOĞRULANDI", res.errors)

        doc = self.es.documents[2500]
        doc["event"]["original"] = doc["event"]["original"].replace("TRAFFIC", "TRAFFlC")
        self.assertGreater(self.verify(end=T0 + 600).corruption_count, 0)

    def test_deletion_detected(self):
        s = self.sealer()
        self.push(s, make_events(0, 0, 500))
        self.clock.t = T0 + 310
        s.tick()
        del self.es.documents[100]
        self.assertGreater(self.verify(end=T0 + 300).corruption_count, 0)

    def test_duplicates_and_gaps(self):
        s = self.sealer()
        self.push(s, make_events(0, 0, 100))
        res = s.ingest(make_events(0, 50, 100))  # 50..149: 50 duplicates
        self.assertEqual((res["accepted"], res["duplicates"]), (50, 50))
        for ev in make_events(0, 100, 50):
            self.es.add_document(ev)
        res = self.push(s, make_events(0, 10150, 10))  # Logstash restart: reserved block skipped
        self.assertEqual(res["gaps"], 1)
        self.clock.t = T0 + 310
        s.tick()
        self.assertEqual(self.verify(end=T0 + 300).status, "DOĞRULANDI")

    def test_restart_replays_wal_and_keeps_chain(self):
        s = self.sealer()
        self.push(s, make_events(0, 0, 300))
        self.push(s, make_events(1, 0, 300))
        self.clock.t = T0 + 320  # window 0 closes (incl. open groups) via timer
        s.tick()
        self.clock.t = T0 + 330
        self.push(s, make_events(0, 300, 200))  # in open group of window 1 -> only in WAL
        s.stop()
        del s  # "crash"

        s2 = self.sealer()
        self.assertEqual(s2.replayed_on_start, 200)
        self.assertEqual(s2.ingest(make_events(0, 300, 200))["duplicates"], 200)
        self.clock.t = T0 + 700
        s2.tick()
        for p in (0, 1):
            res = self.verify(partition=p, end=T0 + 600)
            self.assertEqual(res.status, "DOĞRULANDI", (p, res.errors))
        wins = LocalStore(os.path.join(self.tmp, "store")).list_windows(SRC, 0)
        self.assertEqual(wins[1].prev_window_root, wins[0].window_root)

    def test_empty_windows_sealed_without_traffic(self):
        s = self.sealer()
        self.push(s, make_events(0, 0, 10))
        self.clock.t = T0 + 1800
        s.tick()
        wins = LocalStore(os.path.join(self.tmp, "store")).list_windows(SRC, 0)
        self.assertEqual(len(wins), 6)
        self.assertEqual([w.status for w in wins[1:]], ["EMPTY"] * 5)


class TestLogstashListenerSealing(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        priv, pub = generate_keypair("ecdsa-secp256r1-sha256")
        self.sealer = LiveSealer(os.path.join(self.tmp, "store"), os.path.join(self.tmp, "state"), priv, pub)
        self.mgr = IngestionManager(os.path.join(self.tmp, "ing"), auto_start_logstash=False, live_sealer=self.sealer)
        ok, err, self.item = self.mgr.add_integration(
            {"type": "logstash", "name": "lab", "listener_host": "127.0.0.1", "listener_port": 0,
             "auth_token": "s3cret"}, ["admin"])
        self.assertTrue(ok, err)
        self.mgr._start_single_logstash_listener(self.item)
        self.port = self.mgr._servers[self.item["id"]].server_address[1]

    def tearDown(self):
        self.mgr._stop_single_logstash_listener(self.item["id"])
        shutil.rmtree(self.tmp, ignore_errors=True)

    def post(self, body, token="s3cret"):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/api/ingest/logstash",
                                     data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": f"Bearer {token}"} if token else {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_http_batch_is_sealed(self):
        self.assertEqual(self.post(make_events(0, 0, 10), token=None)[0], 401)
        self.assertEqual(self.post(make_events(0, 0, 10), token="wrong")[0], 401)
        code, res = self.post(make_events(0, 0, 10))
        self.assertEqual((code, res["accepted"]), (200, 10))
        code, res = self.post([{"foo": 1}])
        self.assertEqual(code, 400)
        status = self.mgr.get_status()
        self.assertEqual(status["sealing"]["partitions"][0]["last_seq"], 9)
        item = next(i for i in status["integrations"] if i["id"] == self.item["id"])
        self.assertIsNone(item["auth_token"])
        self.assertTrue(item["auth_token_set"])
        self.assertEqual(item["events_received"], 10)


if __name__ == "__main__":
    unittest.main()


class TestIntegrationLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_deleted_defaults_stay_deleted(self):
        mgr = IngestionManager(self.tmp, auto_start_logstash=False)
        for iid in ("kafka-primary", "logstash-primary"):
            ok, err = mgr.delete_integration(iid, ["admin"])
            self.assertTrue(ok, err)
        self.assertEqual(mgr.get_status()["integrations"], [])
        self.assertEqual(IngestionManager(self.tmp, auto_start_logstash=False).get_status()["integrations"], [])

    def test_change_listener_port(self):
        import socket
        with socket.socket() as so:
            so.bind(("127.0.0.1", 0))
            port = so.getsockname()[1]
        mgr = IngestionManager(self.tmp, auto_start_logstash=False)
        mgr.auto_start_logstash = True
        try:
            ok, err, item = mgr.update_integration("logstash-primary", {"listener_port": port}, ["admin"])
            self.assertTrue(ok, err)
            self.assertEqual(mgr._servers["logstash-primary"].server_address[1], port)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                self.assertEqual(r.status, 200)
        finally:
            for iid in list(mgr._servers):
                mgr._stop_single_logstash_listener(iid)


class TestMissingGroupRecord(TestLiveSealer):
    def test_deleted_group_file_is_corruption(self):
        s = self.sealer()
        for i in range(3):
            self.clock.t = T0 + 10 + i * 70   # > 60 s apart: one group per batch
            self.push(s, make_events(0, i * 100, 100))
        self.clock.t = T0 + 310
        s.tick()
        self.assertEqual(self.verify(end=T0 + 300).status, "DOĞRULANDI")
        gdir = os.path.join(self.tmp, "store", "groups", SRC, "0")
        files = sorted(os.listdir(gdir))
        self.assertGreaterEqual(len(files), 2)
        os.remove(os.path.join(gdir, files[1]))
        res = self.verify(end=T0 + 300)
        self.assertEqual(res.status, "BOZULMA TESPİT EDİLDİ")
        self.assertTrue(any("mühür deposunda bulunamadı" in e for e in res.errors), res.errors)
