"""Access tokens of the Logstash listeners: generation, viewing, rotation with grace period, audit trail."""

import json
import os
import shutil
import tempfile
import time
import unittest
import urllib.error
import urllib.request

from integrity_verifier.api.auth import AuthManager
from integrity_verifier.api.job_manager import JobManager
from integrity_verifier.api.router import APIRouter
from integrity_verifier.core.crypto import generate_keypair
from integrity_verifier.engine import listener_auth
from integrity_verifier.engine.es_client import MockElasticsearchCluster
from integrity_verifier.engine.ingestion_manager import IngestionManager
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.reports.audit_logger import AuditLogger
from integrity_verifier.reports.evidence_pack import EvidencePackBuilder
from integrity_verifier.sealer.shard import ShardSupervisor
from integrity_verifier.storage.local_store import LocalStore
from integrity_verifier.tests.test_live_sealer import make_events
from integrity_verifier.tests.test_sealer_shards import free_port

ADMIN = ["admin"]


class TestTokenRules(unittest.TestCase):
    def test_grace_period(self):
        h = lambda t: {"Authorization": f"Bearer {t}"}
        self.assertTrue(listener_auth.token_ok(h("new"), "new", "old", 100, now=50))
        self.assertTrue(listener_auth.token_ok(h("old"), "new", "old", 100, now=50))
        self.assertFalse(listener_auth.token_ok(h("old"), "new", "old", 100, now=101))
        self.assertFalse(listener_auth.token_ok({}, "new", "", 1e12))
        self.assertFalse(listener_auth.token_ok(h("ş"), "new"))
        self.assertTrue(listener_auth.token_ok({"X-SignaP-Token": "new"}, "new"))

    def test_validation(self):
        self.assertIsNone(listener_auth.validate_token(listener_auth.generate_token()))
        for bad in ("short", "x" * 257, 'aaaaaaaaaaaaaaaaaa"b', "a" * 20 + "\nb"):
            self.assertIsNotNone(listener_auth.validate_token(bad))


class TestShardToken(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        priv, pub = generate_keypair("ecdsa-secp256r1-sha256")
        for name, pem in (("priv.pem", priv), ("pub.pem", pub)):
            with open(os.path.join(self.tmp, name), "w") as f:
                f.write(pem)
        self.sup = ShardSupervisor(os.path.join(self.tmp, "store"), os.path.join(self.tmp, "sealer"),
                                   os.path.join(self.tmp, "priv.pem"), os.path.join(self.tmp, "pub.pem"))
        self.mgr = IngestionManager(os.path.join(self.tmp, "ing"), auto_start_logstash=True,
                                    shard_supervisor=self.sup, demo_defaults=False)
        self.mgr.delete_integration("logstash-primary", ADMIN)
        self.port = free_port()
        ok, err, item = self.mgr.add_integration({"type": "logstash", "name": "t", "listener_port": self.port,
                                                  "listener_host": "127.0.0.1"}, ADMIN)
        self.assertTrue(ok, err)
        self.iid = item["id"]
        self.seq = 0

    def tearDown(self):
        self.sup.stop_all()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def post(self, token):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/api/ingest/logstash",
                                     data=json.dumps(make_events(0, self.seq, 5)).encode(), method="POST")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                self.seq += 5
                return r.status
        except urllib.error.HTTPError as e:
            with e:
                return e.code

    def token(self):
        return self.mgr.get_token(self.iid, ADMIN)[2]["token"]

    def test_generated_rotated_and_revoked(self):
        first = self.token()
        self.assertEqual(len(first), 64)
        self.assertEqual(self.post(None), 401)            # new listeners are never open
        self.assertEqual(self.post(first), 200)

        ok, err, info = self.mgr.rotate_token(self.iid, ADMIN)
        self.assertTrue(ok, err)
        second = info["token"]
        self.assertNotEqual(first, second)
        self.assertIsNotNone(info["previous_valid_until"])
        self.assertEqual(self.post(first), 200)           # grace period
        self.assertEqual(self.post(second), 200)

        ok, err, info = self.mgr.rotate_token(self.iid, ADMIN, revoke_previous=True)
        self.assertTrue(ok, err)
        self.assertIsNone(info["previous_valid_until"])
        self.assertEqual(self.post(second), 401)
        self.assertEqual(self.post(info["token"]), 200)
        self.assertEqual(self.mgr.get_status()["sealing"]["stats"]["accepted"], 20)   # nothing lost on restarts

    def test_expired_previous_token(self):
        first = self.token()
        self.mgr.rotate_token(self.iid, ADMIN)
        target = self.mgr.get_integration(self.iid)
        target["auth_token_prev_until"] = time.time() - 1
        self.mgr._start_single_logstash_listener(target)
        self.assertEqual(self.post(first), 401)

    def test_production_first_start_listener_has_a_token(self):
        d = os.path.join(self.tmp, "fresh")
        tokens = [IngestionManager(d, auto_start_logstash=False, demo_defaults=False)
                  .get_token("logstash-primary", ADMIN)[2]["token"] for _ in range(2)]
        self.assertEqual(len(tokens[0]), 64)
        self.assertEqual(tokens[0], tokens[1])            # persisted across restarts

    def test_status_list_written_back_keeps_token(self):
        first = self.token()
        self.mgr.update_config({"integrations": self.mgr.get_status()["integrations"]}, ADMIN)
        self.assertEqual(self.token(), first)


class TestTokenApi(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        store = LocalStore(os.path.join(self.tmp, "local"))
        es = MockElasticsearchCluster()
        priv, pub = generate_keypair("ecdsa-secp256r1-sha256")
        self.audit = AuditLogger(os.path.join(self.tmp, "audit"))
        jm = JobManager(engine=RangeVerificationEngine(local_store=store, es_client=es, platform_pub_key_pem=pub),
                        local_store=store, audit_logger=self.audit,
                        evidence_pack_builder=EvidencePackBuilder(priv, pub),
                        artifacts_dir=os.path.join(self.tmp, "artifacts"))
        self.mgr = IngestionManager(os.path.join(self.tmp, "ing"), auto_start_logstash=False)
        self.router = APIRouter(AuthManager(os.path.join(self.tmp, "auth")), jm, es_client=es,
                                ingestion_manager=self.mgr)
        self.admin, self.auditor = self.login("admin", "Admin123!"), self.login("auditor", "Auditor123!")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def call(self, method, path, session=None, body=None):
        headers = {"content-type": "application/json"}
        if session:
            headers["authorization"] = f"Bearer {session}"
        status, _, out = self.router.handle_request(method=method, path=path, headers=headers,
                                                    body=json.dumps(body or {}).encode())
        return status, out.decode("utf-8")

    def login(self, user, pw):
        return json.loads(self.call("POST", "/api/auth/login", body={"username": user, "password": pw})[1])["token"]

    def test_admin_only_audited_and_never_leaked(self):
        base = "/api/settings/ingestion/integrations"
        code, out = self.call("POST", base, self.admin, {"type": "logstash", "name": "fw", "listener_port": 9700})
        self.assertEqual(code, 201)
        iid = json.loads(out)["integration"]["id"]
        code, shown = self.call("GET", f"{base}/{iid}/token", self.admin)
        self.assertEqual(code, 200)
        token = json.loads(shown)["token"]
        self.assertEqual(self.call("GET", f"{base}/{iid}/token", self.auditor)[0], 403)
        self.assertEqual(self.call("POST", f"{base}/{iid}/token", self.auditor)[0], 403)
        self.assertEqual(self.call("GET", f"{base}/{iid}/token")[0], 401)
        self.assertEqual(self.call("GET", f"{base}/nope/token", self.admin)[0], 404)
        self.assertEqual(self.call("POST", f"{base}/{iid}/token", self.admin, {"token": "short"})[0], 400)
        code, new = self.call("POST", f"{base}/{iid}/token", self.admin, {"token": "k" * 32})
        self.assertEqual((code, json.loads(new)["token"]), (200, "k" * 32))

        others = out + self.call("GET", "/api/settings/ingestion", self.auditor)[1]
        others += self.call("POST", f"{base}/{iid}", self.admin, {"name": "fw2"})[1]
        others += self.call("POST", f"{base}/{iid}/toggle", self.admin, {"enabled": True})[1]
        others += json.dumps(self.audit.list_entries())
        for secret in (token, "k" * 32):
            self.assertNotIn(secret, others)
        rows = [(e["event_type"], e["username"], e["result_status"]) for e in self.audit.list_entries()]
        self.assertIn(("LISTENER_TOKEN_VIEWED", "admin", "OK"), rows)
        self.assertIn(("LISTENER_TOKEN_VIEWED", "auditor", "REDDEDİLDİ"), rows)
        self.assertIn(("LISTENER_TOKEN_ROTATED", "admin", "OK"), rows)


if __name__ == "__main__":
    unittest.main()
