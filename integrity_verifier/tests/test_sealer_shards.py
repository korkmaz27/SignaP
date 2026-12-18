"""Sealer shard processes, partition ownership and the epoch aggregator."""

import json
import os
import shutil
import socket
import tempfile
import unittest
import urllib.error
import urllib.request

from integrity_verifier.core.crypto import generate_keypair
from integrity_verifier.engine.ingestion_manager import IngestionManager
from integrity_verifier.sealer.live import LiveSealer
from integrity_verifier.sealer.shard import EpochAggregator, ShardSupervisor, migrate_inprocess_state
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.tests.test_live_sealer import Clock, SRC, T0, make_events


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def post(port, events, token="tok"):
    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/ingest/logstash", data=json.dumps(events).encode(),
                                 method="POST", headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


class TestShards(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        priv, pub = generate_keypair("ecdsa-secp256r1-sha256")
        kd = os.path.join(self.tmp, "keys")
        os.makedirs(kd)
        for name, pem in (("platform_private.pem", priv), ("platform_public.pem", pub)):
            with open(os.path.join(kd, name), "w") as f:
                f.write(pem)
        self.sup = ShardSupervisor(os.path.join(self.tmp, "store"), os.path.join(self.tmp, "sealer"),
                                   os.path.join(kd, "platform_private.pem"), os.path.join(kd, "platform_public.pem"))
        self.mgr = IngestionManager(os.path.join(self.tmp, "ing"), auto_start_logstash=True, shard_supervisor=self.sup)
        for iid in ("kafka-primary", "logstash-primary"):
            self.mgr.delete_integration(iid, ["admin"])
        self.ports = []
        self.ids = []
        for name in ("a", "b"):
            port = free_port()
            ok, err, item = self.mgr.add_integration({"type": "logstash", "name": name, "listener_port": port,
                                                      "listener_host": "127.0.0.1", "auth_token": "tok"}, ["admin"])
            self.assertTrue(ok, err)
            self.ports.append(port)
            self.ids.append(item["id"])

    def tearDown(self):
        self.sup.stop_all()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_two_shards_own_disjoint_partitions(self):
        a, b = self.ports
        self.assertEqual(post(a, make_events(0, 0, 100), token="bad")[0], 401)
        self.assertEqual(post(a, make_events(0, 0, 100))[1]["accepted"], 100)
        self.assertEqual(post(b, make_events(1, 0, 100))[1]["accepted"], 100)
        code, res = post(b, make_events(0, 100, 10))          # partition 0 belongs to shard a
        self.assertEqual((code, res["rejected"]), (400, 10))

        status = self.mgr.get_status()
        parts = {(p["source"], p["partition"]): p for p in status["sealing"]["partitions"]}
        self.assertEqual(parts[(SRC, 0)]["shard"], self.ids[0])
        self.assertEqual(parts[(SRC, 1)]["shard"], self.ids[1])
        self.assertEqual(status["sealing"]["stats"]["accepted"], 200)
        rows = {i["id"]: i for i in status["integrations"]}
        self.assertEqual(rows[self.ids[0]]["events_received"], 100)
        self.assertEqual(rows[self.ids[0]]["health_level"], "healthy")

    def test_shard_restart_keeps_sequence_state(self):
        a = self.ports[0]
        post(a, make_events(0, 0, 300))
        item = next(i for i in self.mgr.integrations if i["id"] == self.ids[0])
        self.mgr._start_single_logstash_listener(item)          # restart the process
        code, res = post(a, make_events(0, 200, 200))           # 200..299 already sealed
        self.assertEqual((res["accepted"], res["duplicates"]), (100, 100))

    def test_delete_releases_partitions(self):
        a, b = self.ports
        post(a, make_events(0, 0, 10))
        self.mgr.delete_integration(self.ids[0], ["admin"])
        self.assertEqual(post(b, make_events(0, 10, 10))[1]["accepted"], 10)


class TestEpochAggregator(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.priv, self.pub = generate_keypair("ecdsa-secp256r1-sha256")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_epoch_covers_windows_of_all_shards(self):
        store = os.path.join(self.tmp, "store")
        clock = Clock(T0 + 10)
        shards = [LiveSealer(store, os.path.join(self.tmp, f"s{i}"), self.priv, self.pub, clock=clock,
                             seal_epochs=False, owner_id=f"s{i}", owners_dir=os.path.join(self.tmp, "own"))
                  for i in range(2)]
        shards[0].ingest(make_events(0, 0, 50))
        shards[1].ingest(make_events(1, 0, 50))
        clock.t = T0 + 3700
        for s in shards:
            s.tick()
        self.assertEqual(LocalStore(store).list_epochs(), [])     # shards seal no epochs

        agg = EpochAggregator(store, self.priv, clock=clock)
        clock.t = (T0 // 3600 + 1) * 3600 + 430
        self.assertEqual(agg.tick(), 1)
        ep = LocalStore(store).list_epochs()[0]
        n_windows = sum(1 for s in (0, 1) for w in LocalStore(store).list_windows(SRC, s)
                        if w.start_time < ep.end_time and w.start_time >= ep.start_time)
        self.assertEqual(len(ep.window_roots), n_windows)
        self.assertGreater(n_windows, 2)
        self.assertEqual(agg.tick(), 0)

    def test_migrate_inprocess_state(self):
        store = os.path.join(self.tmp, "store")
        old = os.path.join(self.tmp, "live_sealer")
        clock = Clock(T0 + 10)
        s = LiveSealer(store, old, self.priv, self.pub, clock=clock)
        s.ingest(make_events(0, 0, 70))
        s.stop()
        msg = migrate_inprocess_state(old, store, self.priv, self.pub)
        self.assertIn("1 açık pencere", msg)
        self.assertFalse(os.path.exists(old))
        w = LocalStore(store).list_windows(SRC, 0)
        self.assertEqual((len(w), w[0].event_count), (1, 70))


if __name__ == "__main__":
    unittest.main()


class TestShardTls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        priv, pub = generate_keypair("ecdsa-secp256r1-sha256")
        kd = os.path.join(self.tmp, "keys")
        os.makedirs(kd)
        for name, pem in (("platform_private.pem", priv), ("platform_public.pem", pub)):
            with open(os.path.join(kd, name), "w") as f:
                f.write(pem)
        self.sup = ShardSupervisor(os.path.join(self.tmp, "store"), os.path.join(self.tmp, "sealer"),
                                   os.path.join(kd, "platform_private.pem"), os.path.join(kd, "platform_public.pem"))
        self.mgr = IngestionManager(os.path.join(self.tmp, "ing"), auto_start_logstash=True,
                                    shard_supervisor=self.sup, demo_defaults=False)
        self.mgr.delete_integration("logstash-primary", ["admin"])
        self.port = free_port()
        ok, err, self.item = self.mgr.add_integration(
            {"type": "logstash", "name": "tls", "listener_port": self.port, "listener_host": "127.0.0.1",
             "auth_token": "tok", "tls_enabled": True}, ["admin"])
        self.assertTrue(ok, err)

    def tearDown(self):
        self.sup.stop_all()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_https_with_certificate_verification(self):
        import ssl
        crt = os.path.join(self.sup.tls_dir, "listener.crt")
        ctx = ssl.create_default_context(cafile=crt)          # verifies chain and IP in subjectAltName
        req = urllib.request.Request(f"https://127.0.0.1:{self.port}/api/ingest/logstash",
                                     data=json.dumps(make_events(0, 0, 5)).encode(), method="POST",
                                     headers={"Authorization": "Bearer tok"})
        with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
            self.assertEqual(json.loads(r.read())["accepted"], 5)
        with self.assertRaises(Exception):                     # plain HTTP is not served
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/", timeout=5)
        status = self.mgr.get_status()
        self.assertTrue(status["sealing"]["shards"][0]["tls"])
        self.assertEqual(status["sealing"]["stats"]["accepted"], 5)
        self.assertTrue(self.mgr.test_integration(self.item["id"]).get("success"))   # probe uses https
        self.assertNotIn("kafka", [i["type"] for i in self.mgr.integrations])

    def test_toggle_tls_off_restarts_plain_http(self):
        ok, err, _ = self.mgr.update_integration(self.item["id"], {"tls_enabled": False}, ["admin"])
        self.assertTrue(ok, err)
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/", timeout=5) as r:
            self.assertEqual(r.status, 200)
