"""WAL of the live sealer: bounded write amplification and no loss/duplication after a hard kill at any batch."""

import os
import random
import shutil
import tempfile
import unittest

from integrity_verifier.core.crypto import generate_keypair
from integrity_verifier.sealer.config import SealerConfig
from integrity_verifier.sealer.live import LiveSealer
from integrity_verifier.tests.test_live_sealer import SRC, T0, Clock, make_events


class TestSealerWal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.priv, self.pub = generate_keypair("ecdsa-secp256r1-sha256")
        self.clock = Clock(T0 + 10)
        self.dir = os.path.join(self.tmp, "live")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sealer(self, base, **kw):
        return LiveSealer(os.path.join(base, "store"), os.path.join(base, "state"), self.priv, self.pub,
                          config=SealerConfig(group_max_events=1000), clock=self.clock, seal_epochs=False, **kw)

    def test_open_groups_larger_than_limit_do_not_rewrite_every_batch(self):
        s = self.sealer(self.dir, wal_compact_bytes=50_000)     # open groups alone hold several times this
        calls = []
        orig = s._compact_wal
        s._compact_wal = lambda: (calls.append(1), orig())[1]
        for i in range(0, 900, 10):
            for p in range(4):
                s.ingest(make_events(p, i, 10))
        self.assertGreater(os.path.getsize(s.wal_file), 200_000)
        self.assertLess(len(calls), 8)                           # 360 batches
        s.stop()

    def test_hard_kill_at_any_batch(self):
        rnd = random.Random(7)
        s = self.sealer(self.dir, wal_compact_bytes=60_000)
        nxt = {p: 0 for p in range(4)}
        for step in range(150):
            self.clock.t += rnd.choice([0, 0.5, 3])
            p, n = rnd.randrange(4), rnd.randrange(1, 300)
            res = s.ingest(make_events(p, nxt[p], n))
            self.assertEqual((res["accepted"], res["gaps"]), (n, 0))
            nxt[p] += n
            if step % 10 == 0:                                   # power off: only what is on disk survives
                snap = os.path.join(self.tmp, f"kill{step}")
                shutil.copytree(self.dir, snap)
                s.stop()
                self.dir = snap
                s = self.sealer(snap, wal_compact_bytes=60_000)
                last = {x["partition"]: x["last_seq"] for x in s.status()["partitions"]}
                self.assertEqual(last, {q: v - 1 for q, v in nxt.items() if v})
        self.clock.t += 700
        s.tick()
        for p, total in nxt.items():
            pos = 0
            groups = sorted(s.service.local_store.list_groups(SRC, p), key=lambda g: g.first_offset)
            for g in groups:
                self.assertEqual(g.first_offset, pos)            # no gap, no overlap
                pos = g.last_offset + 1
            self.assertEqual(pos, total)
        s.stop()


if __name__ == "__main__":
    unittest.main()
