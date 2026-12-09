"""
Unit tests for Syslog Forwarder and Multi-Target SIEM Integration.
"""

import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest

from integrity_verifier.reports.syslog_forwarder import SyslogForwarder, SyslogTarget


class TestSyslogForwarder(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_syslog_")
        self.forwarder = SyslogForwarder(self.test_dir)

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_configuration_lifecycle(self):
        # Initial config
        cfg = self.forwarder.get_config()
        self.assertFalse(cfg["enabled"])

        # Add target
        target = self.forwarder.add_target(
            name="QRadar SIEM",
            host="127.0.0.1",
            port=5140,
            protocol="UDP",
            facility="AUTH",
            enabled=True
        )
        self.assertEqual(target.name, "QRadar SIEM")
        self.assertEqual(target.port, 5140)

        # Enable forwarder
        self.forwarder.update_config(enabled=True)
        self.assertTrue(self.forwarder.enabled)

        # Persistence check: reload from disk
        reloaded = SyslogForwarder(self.test_dir)
        self.assertTrue(reloaded.enabled)
        self.assertIn(target.id, reloaded.targets)
        self.assertEqual(reloaded.targets[target.id].name, "QRadar SIEM")

        # Delete target
        self.forwarder.delete_target(target.id)
        self.assertNotIn(target.id, self.forwarder.targets)

    def test_rfc5424_formatting(self):
        packet = self.forwarder.format_rfc5424(
            facility_num=4,   # AUTH
            severity_num=5,   # NOTICE -> PRI = (4*8)+5 = 37
            timestamp_str="2026-09-22T18:40:00Z",
            hostname="sec-node-01",
            app_name="SignaP",
            procid="1024",
            msgid="LOGIN_SUCCESS",
            structured_data='[auth@signap user="admin" client_ip="10.0.0.1"]',
            msg="Kullanıcı başarıyla giriş yaptı"
        )
        packet_str = packet.decode("utf-8")
        self.assertTrue(packet_str.startswith("<37>1 2026-09-22T18:40:00Z sec-node-01 SignaP 1024 LOGIN_SUCCESS"))
        self.assertIn('user="admin"', packet_str)
        self.assertIn("Kullanıcı başarıyla giriş yaptı", packet_str)

    def test_multi_target_udp_delivery(self):
        # Start mock local UDP receiver socket
        received_packets = []
        stop_event = threading.Event()

        mock_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        mock_sock.bind(("127.0.0.1", 0))
        mock_port = mock_sock.getsockname()[1]
        mock_sock.settimeout(0.2)

        def _receiver():
            while not stop_event.is_set():
                try:
                    data, _ = mock_sock.recvfrom(4096)
                    received_packets.append(data.decode("utf-8", errors="replace"))
                except socket.timeout:
                    continue
                except Exception:
                    break

        t = threading.Thread(target=_receiver, daemon=True)
        t.start()

        try:
            # Configure forwarder to deliver to this mock UDP port
            self.forwarder.add_target(
                name="Mock Local Syslog",
                host="127.0.0.1",
                port=mock_port,
                protocol="UDP",
                facility="AUTH",
                enabled=True
            )
            self.forwarder.update_config(enabled=True)

            # Send event
            self.forwarder.send_event(
                event_type="LOGIN_SUCCESS",
                username="admin",
                client_ip="192.168.1.55",
                message="Kullanici basariyla oturum acti",
                severity="NOTICE"
            )

            # Wait briefly for daemon thread dispatch
            for _ in range(20):
                if received_packets:
                    break
                time.sleep(0.05)

            self.assertTrue(len(received_packets) >= 1)
            first_msg = received_packets[0]
            self.assertIn("SignaP", first_msg)
            self.assertIn("LOGIN_SUCCESS", first_msg)
            self.assertIn('user="admin"', first_msg)
            self.assertIn('client_ip="192.168.1.55"', first_msg)
        finally:
            stop_event.set()
            mock_sock.close()
            t.join(timeout=1.0)


if __name__ == "__main__":
    unittest.main()
