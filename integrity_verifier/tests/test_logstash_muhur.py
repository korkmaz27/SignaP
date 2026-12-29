"""logstash/muhur.rb: Logstash'ten geçen yeni bir log türü ayar gerekmeden mühürlenir (ruby yoksa atlanır)."""
import json
import os
import shutil
import subprocess
import unittest

LS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "logstash")
SAHTE = r'''
require "json"
module LogStash; module Json; def self.dump(x); JSON.generate(x); end; end
class Event
  def initialize(h = {}); @h = JSON.parse(JSON.generate(h)); end
  def yol(k); k.start_with?("[") ? k.scan(/\[([^\]]+)\]/).flatten : [k]; end
  def get(k); yol(k).reduce(@h) { |a, x| a.is_a?(Hash) ? a[x] : nil }; end
  def set(k, v); *a, l = yol(k); a.reduce(@h) { |o, x| o[x] ||= {} }[l] = v; end
  def to_hash; @h; end
end; end
load ARGV[0]
g = JSON.parse(STDIN.read)
register(g["ayar"])
puts JSON.generate(filter(LogStash::Event.new(g["olay"])).map(&:to_hash))
'''


@unittest.skipUnless(shutil.which("ruby"), "ruby yok")
class MuhurTest(unittest.TestCase):
    def calistir(self, ds, tip="logs", ayar=None, **olay):
        ayar = {"haric": ["elastic_agent*", "-"], "kopya_dosyasi": os.path.join(LS, "kopya_turleri.txt"),
                "skip": {"microsoft_exchange_server.": "\\A[^0-9]"}, **(ayar or {})}
        o = {"@timestamp": "t", "host": {"name": "h"}, "data_stream": {"type": tip, "dataset": ds, "namespace": "n"}, **olay}
        r = subprocess.run(["ruby", "-e", SAHTE, os.path.join(LS, "muhur.rb")], input=json.dumps({"ayar": ayar, "olay": o}), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_unknown_dataset_is_sealed(self):
        r = self.calistir("yepyeni.urun", message="satır ğ")
        self.assertEqual([x["integrity"]["original"] for x in r], ["satır ğ"])

    def test_dropping_integration_is_sealed_as_raw_copy(self):
        asil, kopya = self.calistir("panw_cortex_xdr.alerts", message="{}")
        self.assertNotIn("integrity", asil)
        self.assertEqual(kopya["data_stream"], {"type": "logs", "dataset": "panw_cortex_xdr.alerts_ham", "namespace": "n"})
        self.assertEqual((kopya["integrity"]["original"], kopya["message"], kopya["host"]["name"]), ("{}", "{}", "h"))

    def test_tested_dataset_is_sealed_directly(self):
        self.assertEqual(len(self.calistir("panw_cortex_xdr.alerts", ayar={"dogrudan": ["panw_cortex_xdr.alerts"]}, message="{}")), 1)

    def test_agent_own_logs_and_metrics_are_not_sealed(self):
        for ds, tip in (("elastic_agent", "logs"), ("elastic_agent.filebeat", "logs"), ("system.cpu", "metrics")):
            self.assertNotIn("integrity", self.calistir(ds, tip, message="x")[0])

    def test_exchange_header_skipped_rest_direct(self):
        ds = "microsoft_exchange_server.messagetracking"
        self.assertNotIn("integrity", self.calistir(ds, message="#Fields")[0])
        r = self.calistir(ds, message="2026")
        self.assertEqual((len(r), r[0]["integrity"]["original"]), (1, "2026"))

    def test_event_without_message_is_sealed(self):
        r = self.calistir("auditd_manager.auditd", auditd={"b": 1, "a": 2})
        self.assertEqual(json.loads(r[0]["integrity"]["original"])["auditd"], {"a": 2, "b": 1})

    def test_windows_text(self):
        w = {"event_data": {"a": 1}}
        self.assertIn('"event_data"', self.calistir("system.security", message="m", winlog=w)[0]["integrity"]["original"])
        self.assertEqual(self.calistir("system.security", ayar={"message_yeter": True}, message="m", winlog=w)[0]["integrity"]["original"], "m")


if __name__ == "__main__":
    unittest.main()
