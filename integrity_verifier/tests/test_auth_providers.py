"""
Unit tests for SignaP Enterprise Authentication Providers (LDAP, LDAPS, SAML 2.0, OIDC).
Zero external dependencies.
"""

import json
import os
import shutil
import tempfile
import unittest

from integrity_verifier.api.auth import AuthManager
from integrity_verifier.api.auth_providers import (
    AuthProviderManager,
    compute_provider_health,
    build_ldap_bind_packet,
    _ber_encode_len,
    _ber_encode_int,
    _ber_encode_octet
)
from integrity_verifier.api.job_manager import JobManager
from integrity_verifier.api.router import APIRouter
from integrity_verifier.core.crypto import generate_keypair
from integrity_verifier.engine.es_client import MockElasticsearchCluster
from integrity_verifier.engine.range_verifier import RangeVerificationEngine
from integrity_verifier.reports.audit_logger import AuditLogger
from integrity_verifier.reports.evidence_pack import EvidencePackBuilder
from integrity_verifier.reports.syslog_forwarder import SyslogForwarder
from integrity_verifier.storage.local_store import LocalStore


class TestAuthProviderManager(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.mgr = AuthProviderManager(self.tmp_dir)

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_default_providers_loaded(self):
        cfg = self.mgr.get_config()
        self.assertIn("ldap", cfg)
        self.assertIn("ldaps", cfg)
        self.assertIn("saml", cfg)
        self.assertIn("oidc", cfg)
        self.assertTrue(cfg["ldap"]["enabled"])
        self.assertEqual(cfg["ldap"]["port"], 389)
        self.assertEqual(cfg["ldaps"]["port"], 636)

    def test_update_config_admin_only(self):
        # Non-admin update fails
        ok, err, cfg = self.mgr.update_config({"ldap": {"host": "new-ldap.local"}}, user_roles=["analyst"])
        self.assertFalse(ok)
        self.assertIn("Yetkisiz", err)

        # Admin update succeeds and persists
        ok, err, cfg = self.mgr.update_config({"ldap": {"host": "new-ldap.local"}}, user_roles=["admin"])
        self.assertTrue(ok)
        self.assertIsNone(err)
        self.assertEqual(cfg["ldap"]["host"], "new-ldap.local")

        # Reload from disk
        mgr2 = AuthProviderManager(self.tmp_dir)
        self.assertEqual(mgr2.get_config()["ldap"]["host"], "new-ldap.local")

    def test_test_provider_connection(self):
        # SAML / OIDC test connection
        saml_res = self.mgr.test_provider_connection("saml", {"sso_url": "https://identity.example.com/sso"})
        self.assertIn("success", saml_res)

        oidc_res = self.mgr.test_provider_connection("oidc", {"issuer_url": "https://auth.example.com"})
        self.assertIn("success", oidc_res)

        # Unknown provider
        bad_res = self.mgr.test_provider_connection("unknown_provider")
        self.assertFalse(bad_res["success"])

    def test_asn1_ber_encoding(self):
        # Test BER length encoding
        self.assertEqual(_ber_encode_len(5), bytes([5]))
        self.assertEqual(_ber_encode_len(200), bytes([0x81, 200]))

        # Test BER integer encoding
        self.assertEqual(_ber_encode_int(1), bytes([0x02, 0x01, 0x01]))

        # Test BER octet string
        octet = _ber_encode_octet(0x04, b"test")
        self.assertEqual(octet, bytes([0x04, 0x04]) + b"test")

        # Test LDAP bind packet creation
        packet = build_ldap_bind_packet(1, "cn=admin,dc=local", "secret")
        self.assertIsInstance(packet, bytes)
        self.assertTrue(packet.startswith(bytes([0x30])))  # SEQUENCE tag

    def test_multi_provider_crud(self):
        # 1. Add new arbitrary provider (e.g. secondary OpenLDAP)
        ok, err, item = self.mgr.add_provider({
            "type": "ldap",
            "name": "Şube 2 OpenLDAP Dizin Sunucusu",
            "host": "ldap2.sube.local",
            "port": 389,
            "base_dn": "dc=sube,dc=local"
        }, user_roles=["admin"])
        self.assertTrue(ok)
        self.assertIsNone(err)
        self.assertIsNotNone(item)
        pid = item["id"]

        # Ensure total providers > 4
        cfg = self.mgr.get_config()
        self.assertGreater(len(cfg["providers"]), 4)

        # 2. Update provider
        ok, err, updated = self.mgr.update_provider(pid, {
            "name": "Şube 2 Güncellenmiş LDAP",
            "port": 3389
        }, user_roles=["admin"])
        self.assertTrue(ok)
        self.assertEqual(updated["name"], "Şube 2 Güncellenmiş LDAP")
        self.assertEqual(updated["port"], 3389)

        # 3. Toggle provider
        ok, err, toggled = self.mgr.toggle_provider(pid, enabled=False, user_roles=["admin"])
        self.assertTrue(ok)
        self.assertFalse(toggled["enabled"])
        self.assertEqual(toggled["status"], "DISABLED")

        # 4. Delete provider
        ok, err = self.mgr.delete_provider(pid, user_roles=["admin"])
        self.assertTrue(ok)
        ids = [p["id"] for p in self.mgr.get_config()["providers"]]
        self.assertNotIn(pid, ids)

    def test_compute_provider_health_sla_thresholds(self):
        import time
        now = time.time()

        # 1. Pasif (disabled)
        h_dis = compute_provider_health({"enabled": False, "status": "ONLINE", "last_test_timestamp": now - 10}, current_time=now)
        self.assertEqual(h_dis["health_level"], "disabled")
        self.assertEqual(h_dis["health_badge_class"], "badge-neutral")
        self.assertIn("Pasif", h_dis["health_status"])

        # 2. Offline / Error
        h_off = compute_provider_health({"enabled": True, "status": "UNREACHABLE", "last_test_timestamp": now - 30}, current_time=now)
        self.assertEqual(h_off["health_level"], "critical")
        self.assertEqual(h_off["health_badge_class"], "badge-danger")
        self.assertIn("Çevrimdışı", h_off["health_status"])

        # 3. < 3 minutes: Healthy / Online
        h_green = compute_provider_health({"enabled": True, "status": "ONLINE", "last_test_timestamp": now - 100}, current_time=now)
        self.assertEqual(h_green["health_level"], "healthy")
        self.assertEqual(h_green["health_badge_class"], "badge-success")
        self.assertIn("Aktif", h_green["health_status"])

        # 4. 3 - 10 minutes: Delayed / Warning
        h_yellow = compute_provider_health({"enabled": True, "status": "ONLINE", "last_test_timestamp": now - 400}, current_time=now)
        self.assertEqual(h_yellow["health_level"], "delayed")
        self.assertEqual(h_yellow["health_badge_class"], "badge-warning")
        self.assertIn("Uyarı", h_yellow["health_status"])

        # 5. >= 10 minutes: Warning / Test pending
        h_old = compute_provider_health({"enabled": True, "status": "ONLINE", "last_test_timestamp": now - 1200}, current_time=now)
        self.assertEqual(h_old["health_level"], "delayed")
        self.assertEqual(h_old["health_badge_class"], "badge-warning")
        self.assertIn("Sınama Bekleniyor", h_old["health_status"])

    def test_admin_only_permission_check(self):
        # Non-admin cannot add provider
        ok, err, _ = self.mgr.add_provider({"type": "saml", "name": "Test SAML"}, user_roles=["auditor"])
        self.assertFalse(ok)
        self.assertIn("Yetkisiz", err)

        # Non-admin cannot toggle provider
        ok, err, _ = self.mgr.toggle_provider("ldap-primary", enabled=False, user_roles=["analyst"])
        self.assertFalse(ok)
        self.assertIn("Yetkisiz", err)

        # Non-admin cannot delete provider
        ok, err = self.mgr.delete_provider("ldap-primary", user_roles=["analyst"])
        self.assertFalse(ok)
        self.assertIn("Yetkisiz", err)



class TestAuthManagerWithProviders(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.syslog_dir = os.path.join(self.tmp_dir, "syslog")
        self.syslog = SyslogForwarder(self.syslog_dir)
        self.auth = AuthManager(self.tmp_dir, syslog_forwarder=self.syslog)

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_create_local_user_requires_password(self):
        # Local user with password succeeds
        user = self.auth.create_user("local_alice", "securepass123", auth_provider="local")
        self.assertEqual(user.username, "local_alice")
        self.assertEqual(user.auth_provider, "local")
        self.assertTrue(bool(user.password_hash))

    def test_create_external_user_bypasses_local_password(self):
        # External user without password succeeds
        user = self.auth.create_user(
            "ldap_bob",
            password="",
            roles=["analyst"],
            elastic_user="elastic_bob",
            auth_provider="ldap"
        )
        self.assertEqual(user.username, "ldap_bob")
        self.assertEqual(user.auth_provider, "ldap")
        self.assertEqual(user.password_hash, "EXTERNAL_IDP_LDAP")

    def test_external_authentication_flow(self):
        from unittest.mock import patch, MagicMock
        from integrity_verifier.api.auth_providers import parse_ldap_bind_response_code, escape_ldap_dn_value

        # Verify RFC 4514 LDAP DN escaping
        self.assertEqual(escape_ldap_dn_value("alice,ou=admin"), r"alice\,ou\=admin")

        # Verify BER BindResponse parser: resultCode=0 (success) vs resultCode=49 (invalidCredentials)
        ldap_ok_pkt = bytes([0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00])
        ldap_err_pkt = bytes([0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x31, 0x04, 0x00, 0x04, 0x00])
        self.assertEqual(parse_ldap_bind_response_code(ldap_ok_pkt), 0)
        self.assertEqual(parse_ldap_bind_response_code(ldap_err_pkt), 49)
        self.assertIsNone(parse_ldap_bind_response_code(b"garbage"))

        # Create external users for ldap and oidc
        self.auth.create_user("corp_carol", "", roles=["auditor"], auth_provider="ldap")
        self.auth.create_user("oidc_dave", "", roles=["analyst"], auth_provider="oidc")

        # 1. Fail-closed when LDAP server is unreachable (must NOT bypass auth)
        with patch("socket.socket") as mock_sock_cls:
            mock_sock = MagicMock()
            mock_sock.connect.side_effect = ConnectionRefusedError("refused")
            mock_sock_cls.return_value = mock_sock
            ok, token, err = self.auth.authenticate("corp_carol", "CorpPass2026!")
            self.assertFalse(ok)
            self.assertIsNone(token)
            self.assertIn("erişilemedi", err)

        # 2. LDAP BindResponse resultCode=49 (invalidCredentials) must FAIL
        with patch("socket.socket") as mock_sock_cls:
            mock_sock = MagicMock()
            mock_sock.recv.return_value = ldap_err_pkt
            mock_sock_cls.return_value = mock_sock
            ok, token, err = self.auth.authenticate("corp_carol", "BadPass2026!")
            self.assertFalse(ok)
            self.assertIsNone(token)

        # 3. LDAP BindResponse resultCode=0 (success) must SUCCEED
        with patch("socket.socket") as mock_sock_cls:
            mock_sock = MagicMock()
            mock_sock.recv.return_value = ldap_ok_pkt
            mock_sock_cls.return_value = mock_sock
            ok, token, err = self.auth.authenticate("corp_carol", "CorpPass2026!")
            self.assertTrue(ok)
            self.assertIsNotNone(token)
            self.assertIsNone(err)

        # 4. OIDC direct password login must fail closed (no dummy password bypass)
        ok, token, err = self.auth.authenticate("oidc_dave", "AnyPassword123!")
        self.assertFalse(ok)
        self.assertIsNone(token)

        # 5. External user cannot change password via local platform
        ch_ok, ch_err = self.auth.change_password("corp_carol", "old", "newpassword123")
        self.assertFalse(ch_ok)
        self.assertIn("harici", ch_err.lower())

    def test_update_user_auth_provider(self):
        user = self.auth.create_user("eve", "initial123", roles=["analyst"], auth_provider="local")
        self.assertEqual(user.auth_provider, "local")

        # Switch to SAML
        ok, err = self.auth.update_user("eve", auth_provider="saml")
        self.assertTrue(ok)
        self.assertEqual(self.auth.users["eve"].auth_provider, "saml")

        # Re-list users returns updated auth_provider
        user_list = self.auth.list_users()
        eve_dict = next(u for u in user_list if u["username"] == "eve")
        self.assertEqual(eve_dict["auth_provider"], "saml")


class TestRouterAuthProviders(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_auth_prov_")
        self.store = LocalStore(os.path.join(self.test_dir, "local"))
        self.es = MockElasticsearchCluster()
        self.audit = AuditLogger(os.path.join(self.test_dir, "audit"))
        self.priv, self.pub = generate_keypair("ecdsa-secp256r1-sha256")
        self.builder = EvidencePackBuilder(self.priv, self.pub)
        self.engine = RangeVerificationEngine(
            local_store=self.store,
            es_client=self.es,
            platform_pub_key_pem=self.pub
        )
        self.jm = JobManager(
            engine=self.engine,
            local_store=self.store,
            audit_logger=self.audit,
            evidence_pack_builder=self.builder,
            artifacts_dir=os.path.join(self.test_dir, "artifacts")
        )
        self.auth = AuthManager(os.path.join(self.test_dir, "auth"))
        self.router = APIRouter(self.auth, self.jm)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir, ignore_errors=True)

    def _get_token(self):
        ok, token, _ = self.auth.authenticate("admin", "Admin123!")
        return token

    def test_router_get_auth_providers(self):
        token = self._get_token()
        code, headers, body = self.router.handle_request(
            "GET",
            "/api/settings/auth/providers",
            {"authorization": f"Bearer {token}"},
            b""
        )
        self.assertEqual(code, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertIn("ldap", data)
        self.assertIn("ldaps", data)
        self.assertIn("saml", data)
        self.assertIn("oidc", data)

    def test_router_create_external_user(self):
        admin_user = self.auth.users["admin"]
        post_data = {
            "username": "ldap_frank",
            "password": "",  # Empty password allowed for external
            "roles": ["analyst"],
            "auth_provider": "ldap"
        }
        code, headers, body = self.router._handle_create_user(admin_user, post_data, "127.0.0.1")
        self.assertEqual(code, 201)
        resp = json.loads(body.decode("utf-8"))
        self.assertTrue(resp["success"])
        self.assertEqual(resp["username"], "ldap_frank")
        self.assertEqual(resp["auth_provider"], "ldap")

    def test_router_test_auth_provider(self):
        token = self._get_token()
        post_bytes = json.dumps({
            "provider": "saml",
            "params": {"sso_url": "https://idp.local/sso"}
        }).encode("utf-8")
        code, headers, body = self.router.handle_request(
            "POST",
            "/api/settings/auth/providers/test",
            {
                "authorization": f"Bearer {token}",
                "content-type": "application/json"
            },
            post_bytes
        )
        self.assertEqual(code, 200)
        resp = json.loads(body.decode("utf-8"))
        self.assertIn("success", resp)

    def test_router_multi_provider_crud_flow(self):
        token = self._get_token()

        # 1. Add new provider via POST /api/settings/auth/providers/items
        add_payload = {
            "type": "ldaps",
            "name": "Yedek LDAPS Sunucusu",
            "host": "ldaps-backup.kurum.local",
            "port": 636,
            "base_dn": "dc=kurum,dc=local"
        }
        code, _, body = self.router.handle_request(
            "POST",
            "/api/settings/auth/providers/items",
            {"authorization": f"Bearer {token}", "content-type": "application/json"},
            json.dumps(add_payload).encode("utf-8")
        )
        self.assertEqual(code, 201)
        resp = json.loads(body.decode("utf-8"))
        self.assertTrue(resp["success"])
        new_id = resp["provider"]["id"]

        # 2. Update provider via POST /api/settings/auth/providers/items/<id>
        update_payload = {"name": "Güncellenmiş Yedek LDAPS"}
        code, _, body = self.router.handle_request(
            "POST",
            f"/api/settings/auth/providers/items/{new_id}",
            {"authorization": f"Bearer {token}", "content-type": "application/json"},
            json.dumps(update_payload).encode("utf-8")
        )
        self.assertEqual(code, 200)
        resp = json.loads(body.decode("utf-8"))
        self.assertEqual(resp["provider"]["name"], "Güncellenmiş Yedek LDAPS")

        # 3. Toggle provider via POST /api/settings/auth/providers/items/<id>/toggle
        code, _, body = self.router.handle_request(
            "POST",
            f"/api/settings/auth/providers/items/{new_id}/toggle",
            {"authorization": f"Bearer {token}", "content-type": "application/json"},
            json.dumps({"enabled": False}).encode("utf-8")
        )
        self.assertEqual(code, 200)
        resp = json.loads(body.decode("utf-8"))
        self.assertFalse(resp["provider"]["enabled"])

        # 4. Test provider via POST /api/settings/auth/providers/items/<id>/test
        code, _, body = self.router.handle_request(
            "POST",
            f"/api/settings/auth/providers/items/{new_id}/test",
            {"authorization": f"Bearer {token}", "content-type": "application/json"},
            b"{}"
        )
        self.assertEqual(code, 200)

        # 5. Delete provider via DELETE /api/settings/auth/providers/items/<id>
        code, _, body = self.router.handle_request(
            "DELETE",
            f"/api/settings/auth/providers/items/{new_id}",
            {"authorization": f"Bearer {token}"},
            b""
        )
        self.assertEqual(code, 200)
        resp = json.loads(body.decode("utf-8"))
        self.assertTrue(resp["success"])


if __name__ == "__main__":
    unittest.main()

