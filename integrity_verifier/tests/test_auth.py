"""
Unit tests for AuthManager, RBAC, and event content redaction.
"""

import os
import shutil
import tempfile
import unittest

from integrity_verifier.api.auth import AuthManager, AUTH_RISK_NOTICE


class TestAuth(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_auth_")
        self.auth = AuthManager(self.test_dir, elastic_mapping_enabled=False)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_default_users_and_authentication(self):
        # Admin login
        ok, token, err = self.auth.authenticate("admin", "Admin123!")
        self.assertTrue(ok)
        self.assertIsNotNone(token)
        self.assertIsNone(err)

        user = self.auth.get_user_from_token(token)
        self.assertIsNotNone(user)
        self.assertEqual(user.username, "admin")

    def test_invalid_password_and_lockout(self):
        # 5 failed logins triggers account lockout
        for _ in range(4):
            ok, token, err = self.auth.authenticate("auditor", "WrongPass")
            self.assertFalse(ok)
            self.assertEqual(err, "Geçersiz kullanıcı adı veya parola")

        # 5th attempt locks account
        ok, token, err = self.auth.authenticate("auditor", "WrongPass")
        self.assertFalse(ok)

        # 6th attempt with correct pass should now fail due to lock
        ok, token, err = self.auth.authenticate("auditor", "Auditor123!")
        self.assertFalse(ok)
        self.assertIn("kilitlenmiştir", err)

    def test_rbac_event_content_visibility(self):
        admin_user = self.auth.users["admin"]
        restricted_user = self.auth.users["restricted_user"]

        events = [
            {
                "_offset": 101,
                "integrity": {"source": "syslog:0", "seq": 101},
                "event": {"original": "User logged in with credit card 1234-5678"}
            }
        ]

        # Admin can view raw content
        admin_events = self.auth.filter_event_content_for_user(admin_user, "syslog", events)
        self.assertIn("event", admin_events[0])
        self.assertEqual(admin_events[0]["event"]["original"], "User logged in with credit card 1234-5678")

        # Restricted user gets redacted content
        restricted_events = self.auth.filter_event_content_for_user(restricted_user, "syslog", events)
        self.assertNotIn("event", restricted_events[0])
        self.assertTrue(restricted_events[0]["_content_redacted"])
        self.assertEqual(restricted_events[0]["_offset"], 101)

    def test_governance_risk_notice(self):
        status = self.auth.get_auth_status()
        self.assertFalse(status["elastic_mapping_enabled"])
        self.assertIsNone(status["risk_notice"])


if __name__ == "__main__":
    unittest.main()
