"""Real RFC 3161 token made with openssl: imprint/signature inspection and credit-safe retries."""

import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from integrity_verifier.engine import kamusm_manager as kmod
from integrity_verifier.engine.kamusm_manager import KamuSmManager, inspect_token

CNF = """[a]
serial={d}/ser
crypto_device=builtin
signer_cert={d}/crt
signer_key={d}/key
signer_digest=sha256
default_policy=1.2.3.4
digests=sha256
accuracy=secs:1
ordering=yes
tsa_name=no
ess_cert_id_chain=no
[tsa]
default_tsa=a
"""


class TestToken(unittest.TestCase):
    def setUp(self):
        self.d = d = tempfile.mkdtemp()
        self.f = os.path.join(d, "epoch.json")
        with open(self.f, "w") as f:
            f.write('{"epoch": 1}')
        with open(d + "/cnf", "w") as f:
            f.write(CNF.format(d=d))
        with open(d + "/ser", "w") as f:
            f.write("01")
        for a in (["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d + "/key", "-out", d + "/crt", "-days", "9",
                   "-subj", "/CN=TEST TSA", "-addext", "extendedKeyUsage=critical,timeStamping"],
                  ["ts", "-query", "-data", self.f, "-sha256", "-cert", "-out", d + "/q"],
                  ["ts", "-reply", "-config", d + "/cnf", "-queryfile", d + "/q", "-token_out", "-out", self.f + ".zd"],
                  ["ts", "-reply", "-config", d + "/cnf", "-queryfile", d + "/q", "-out", d + "/full"]):
            subprocess.run(["openssl", *a], check=True, capture_output=True)
        self.km = KamuSmManager(os.path.join(d, "k"))
        self.km.config.update(customer_no="1", customer_pass="parola1234")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_inspect(self):
        with open(self.f + ".zd", "rb") as f:
            token = f.read()
        i = token.index(bytes.fromhex("06092a864886f70d010702")) + 11       # [0] EXPLICIT -> bare SignedData
        with open(self.d + "/bare", "wb") as f:
            f.write(token[i + 2 + (token[i + 1] & 0x7F):])                   # as the Kamu SM client stores it
        for zd in (self.f + ".zd", self.d + "/full", self.d + "/bare"):
            t = inspect_token(self.f, zd)
            self.assertEqual((t["parsed"], t["imprint_ok"], t["signature_ok"]), (True, True, True), t)
            self.assertIn("TEST TSA", t["signer"])
        with open(self.f, "a") as f:
            f.write(" ")
        self.assertIs(inspect_token(self.f, self.f + ".zd")["imprint_ok"], False)
        self.assertEqual(self.km.verify_epoch_file(self.f)["status"], "TAMPERED")

    def test_client_error_text_is_never_valid(self):
        r = subprocess.CompletedProcess([], 0, "x.zd dosyasini okurken hata ile karsilasildi.", "")
        with mock.patch.object(kmod, "inspect_token", return_value={}), mock.patch.object(kmod.subprocess, "run", return_value=r):
            self.assertFalse(self.km.verify_epoch_file(self.f)["valid"])

    def test_no_retry_when_a_stamp_may_have_been_charged(self):
        os.unlink(self.f + ".zd")
        for err, calls in (("Exception in thread main", 1), ("java.net.ConnectException: Connection refused", 3)):
            r = subprocess.CompletedProcess([], 1, "", err)
            with mock.patch.object(kmod.subprocess, "run", return_value=r) as run:
                self.assertFalse(self.km.sign_epoch_file(self.f, retry_delay_seconds=0)["success"])
            self.assertEqual(run.call_count, calls)


if __name__ == "__main__":
    unittest.main()
