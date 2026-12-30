"""Epoch aggregator timestamps epochs with Kamu SM; the verifier checks window coverage."""

import os
import shutil
import tempfile
import unittest

from integrity_verifier.core.crypto import generate_keypair
from integrity_verifier.engine.es_client import ElasticsearchAccessException, MockElasticsearchCluster
from integrity_verifier.engine.kamusm_manager import KamuSmManager
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.engine.seal_status import SealStatusLookup
from integrity_verifier.reports.pdf_generator import tr_time
from integrity_verifier.sealer.live import LiveSealer
from integrity_verifier.sealer.shard import EpochAggregator
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.tests.test_live_sealer import Clock, SRC, T0, iso, make_events

HOUR = (T0 // 3600) * 3600


class TestEpochKamuSm(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.priv, self.pub = generate_keypair("ecdsa-secp256r1-sha256")
        self.store_dir = os.path.join(self.tmp, "store")
        self.clock = Clock(T0 + 10)
        self.es = MockElasticsearchCluster()
        self.kamusm = KamuSmManager(os.path.join(self.tmp, "kamusm"))
        self.sealer = LiveSealer(self.store_dir, os.path.join(self.tmp, "s"), self.priv, self.pub,
                                 clock=self.clock, seal_epochs=False)
        self.agg = EpochAggregator(self.store_dir, self.priv, clock=self.clock, kamusm_manager=self.kamusm,
                                   kamusm_test_mode=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def feed(self):
        evs = make_events(0, 0, 200)
        self.sealer.ingest(evs)
        for ev in evs:
            self.es.add_document(ev)

    def verify(self):
        eng = RangeVerificationEngine(local_store=LocalStore(self.store_dir), es_client=self.es,
                                      platform_pub_key_pem=self.pub, kamusm_manager=self.kamusm)
        return eng.verify_range(SRC, 0, iso(T0), iso(T0 + 600))

    def test_epochs_sealed_after_enabling_are_stamped(self):
        self.kamusm.update_config({"enabled": True, "customer_no": "1", "customer_pass": "x"})
        self.agg.tick()                            # first tick: remember where stamping starts
        self.feed()
        self.clock.t = HOUR + 3600 + 430           # the hour with the data is over -> epoch + stamp
        self.sealer.tick()
        self.assertGreaterEqual(self.agg.tick(), 1)
        eps = LocalStore(self.store_dir).list_epochs()
        last = LocalStore(self.store_dir)._get_epoch_path(eps[-1].epoch_id)
        self.assertTrue(os.path.exists(last + ".zd"))
        self.assertEqual(self.agg.stamp_status()["last_stamped"], eps[-1].epoch_id)
        res = self.verify()
        self.assertEqual(res.status, "DOĞRULANDI")
        self.assertEqual(res.kamusm_status, "DOĞRULANDI", res.kamusm_details)
        self.assertIn("TEST", res.kamusm_details)

        with open(last, "a") as f:                 # tampering with the epoch file breaks the stamp
            f.write(" ")
        self.assertEqual(self.verify().kamusm_status, "BOZULMA TESPİT EDİLDİ")

    def test_search_page_shows_the_real_seal_state(self):
        look = lambda seq, src=f"{SRC}:0": SealStatusLookup(LocalStore(self.store_dir), self.kamusm).status({"source": src, "seq": seq})
        self.kamusm.update_config({"enabled": True, "customer_no": "1", "customer_pass": "x"})
        self.agg.tick()
        self.assertEqual(SealStatusLookup(LocalStore(self.store_dir)).status(None)["status"], "Mühürsüz")
        self.assertEqual(look(5)["status"], "Mühür Bekliyor")
        self.feed()
        self.clock.t = HOUR + 3600 + 430
        self.sealer.tick()
        self.assertEqual((look(5)["status"], look(5)["kamusm_status"]), ("Mühürlü", "Damga Bekliyor"))
        self.agg.tick()
        self.assertEqual((look(199)["status"], look(199)["kamusm_status"]), ("Mühürlü", "Damgalı (TEST)"))
        self.assertEqual(look(200)["status"], "Mühür Bekliyor")
        self.assertIn(f"Mühür penceresi: {tr_time(iso(T0))}", look(5)["seal_detail"])
        self.assertEqual(look(1, "../x:0")["status"], "Mühürsüz")
        eps = LocalStore(self.store_dir).list_epochs()
        with open(LocalStore(self.store_dir)._get_epoch_path(eps[-1].epoch_id), "a") as f:
            f.write(" ")
        self.assertEqual(look(5)["kamusm_status"], "Damga Bozulma")

    def test_unknown_unsealed_count_is_not_full_verification(self):
        self.feed()
        self.clock.t = HOUR + 3600 + 430
        self.sealer.tick()
        self.assertEqual(self.verify().status, "DOĞRULANDI")
        def fail(*a):
            raise ElasticsearchAccessException("403")
        self.es.count_out_of_scope_events = fail
        res = self.verify()
        self.assertEqual(res.status, "KISMEN DOĞRULANDI")
        self.assertTrue(res.errors)

    def test_untouched_copy_is_verified_but_never_hides_a_change(self):
        self.feed()
        self.clock.t = HOUR + 3600 + 430
        self.sealer.tick()
        docs = self.es.documents
        for d in docs:                             # ingest pipeline removed event.original, the copy stayed
            d["integrity"]["original"] = d["event"].pop("original")
        self.assertEqual(self.verify().status, "DOĞRULANDI")
        docs[3]["event"]["original"] = "changed"   # altered text next to a correct copy
        self.assertEqual(self.verify().status, "BOZULMA TESPİT EDİLDİ")
        del docs[3]["event"]["original"]
        docs[3]["integrity"]["original"] += "x"
        self.assertEqual(self.verify().status, "BOZULMA TESPİT EDİLDİ")

    def test_failure_is_retried_and_history_not_stamped(self):
        self.feed()
        self.clock.t = HOUR + 3600 + 430
        self.sealer.tick()
        self.agg.tick()                            # Kamu SM disabled: epoch sealed, no stamp
        self.kamusm.update_config({"enabled": True, "customer_no": "1", "customer_pass": "x"})
        self.agg.kamusm_test_mode = False          # real call -> fails (no java/jar here)
        self.clock.t += 3600
        self.agg.tick()                            # enabling stamps only epochs from now on
        self.agg.tick()
        eps = LocalStore(self.store_dir).list_epochs()
        p0 = LocalStore(self.store_dir)._get_epoch_path(eps[0].epoch_id)
        self.assertFalse(os.path.exists(p0 + ".zd"))
        st = self.agg.stamp_status()
        self.assertTrue(st["last_error"])
        self.assertEqual(self.verify().kamusm_status, "DAMGA BEKLİYOR")
        self.agg._stamp_key = None                 # restart / corrected settings skip the back-off
        self.agg.kamusm_test_mode = True           # service back -> pending epoch gets stamped
        self.agg.tick()
        self.assertIsNone(self.agg.stamp_status()["last_error"])
        self.assertEqual(self.agg.stamp_status()["pending"], 0)


if __name__ == "__main__":
    unittest.main()
