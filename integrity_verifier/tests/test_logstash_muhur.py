"""logstash/muhur.rb: Logstash'ten geçen yeni bir log türü ayar gerekmeden mühürlenir (ruby yoksa atlanır)."""
import json
import os
import shutil
import subprocess
import tempfile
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

    def test_structured_event_is_sealed_with_its_fields(self):
        r = self.calistir("endpoint.events.file", message="Endpoint file event", file={"path": "/etc/passwd"}, process={"name": "vi"})
        t = json.loads(r[0]["integrity"]["original"])
        self.assertEqual((t["file"]["path"], t["process"]["name"], t["message"]), ("/etc/passwd", "vi", "Endpoint file event"))

    def test_line_reading_input_is_sealed_as_the_line(self):
        r = self.calistir("system.syslog", message="satır", input={"type": "journald"}, process={"pid": 1})
        self.assertEqual(r[0]["integrity"]["original"], "satır")

    def test_verifier_reads_structured_event(self):
        from integrity_verifier.core.raw_text import raw_event_text as oku
        c = json.dumps({"file": {"path": "/a"}, "message": "Endpoint file event"})
        self.assertEqual(oku({"event": {"original": "Endpoint file event"}, "integrity": {"original": c}}), c)
        self.assertEqual(oku({"event": {"original": "değişti"}, "integrity": {"original": c}}), "değişti")

    def test_windows_text(self):
        w = {"event_data": {"a": 1}}
        self.assertIn('"event_data"', self.calistir("system.security", message="m", winlog=w)[0]["integrity"]["original"])
        self.assertEqual(self.calistir("system.security", ayar={"message_yeter": True}, message="m", winlog=w)[0]["integrity"]["original"], "m")


ZINCIR = SAHTE.split("load ARGV[0]")[0].replace("def to_hash; @h; end", """def to_hash; @h.reject { |k, _| k == "@metadata" }; end
  def ham; @h; end
  def tag(x); (@h["tags"] ||= []) << x; end
  def remove(k); *a, l = yol(k); (a.reduce(@h) { |o, x| o[x] || {} }).delete(l); end
  def sprintf(s); s.gsub(/%\\{([^}]+)\\}/) { get($1) || $& }; end""") + r'''
def yukle(f, p); o = Object.new; o.instance_eval(File.read(f, encoding: "UTF-8")); o.register(p); o; end
g = JSON.parse(STDIN.read)
bas, son, seq = yukle(ARGV[0], g["yakala"]), yukle(ARGV[0], g["karar"]), yukle(ARGV[1], g["seq"])
e = LogStash::Event.new(g["olay"])
bas.filter(e)
g["filtre"].each { |k, v| v.nil? ? e.remove(k) : e.set(k, v) }          # müşterinin kendi filtreleri
e.set("[@metadata][signap_hedef]", g["hedef"])
puts JSON.generate(son.filter(e).flat_map { |x| seq.filter(x) }.map(&:ham))
'''


@unittest.skipUnless(shutil.which("ruby"), "ruby yok")
class MevcutHatTest(unittest.TestCase):
    """logstash/sunucu düzeni: hattın başında yakala, sonunda karar ver, numara ver."""

    def calistir(self, olay, hedef="h1", filtre=None, valf=False):
        with tempfile.TemporaryDirectory() as t:
            if valf:
                open(t + "/page.0", "wb").write(b"x" * 1000)
            g = {"olay": {"@timestamp": "t", **olay}, "hedef": hedef, "filtre": filtre or {}, "yakala": {"mod": "yakala"},
                 "karar": {"mod": "karar", "hedefler": {"h1": ["dogrudan", "logs", "generic", "default", "true"], "h2": ["kopya", "FW-Ağ-%{tur}-"]},
                           "haric": ["elastic_agent*"], "kopya_dosyasi": os.path.join(LS, "kopya_turleri.txt"), "skip": {}},
                 "seq": {"bolum": 11, "state_dir": t + "/s", "queue_dir": t, "queue_max_bytes": 1000}}
            r = subprocess.run(["ruby", "-E", "UTF-8", "-e", ZINCIR, os.path.join(LS, "muhur.rb"), os.path.join(LS, "sunucu", "seq.rb")],
                               input=json.dumps(g), capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            return json.loads(r.stdout)

    def test_original_line_survives_customer_filters(self):
        r, = self.calistir({"message": "<13>ham satır"}, filtre={"message": "ayrıştırılmış", "[data_stream][dataset]": "fw.log"})
        self.assertEqual((r["integrity"]["original"], r["message"]), ("<13>ham satır", "ayrıştırılmış"))
        self.assertEqual((r["integrity"]["source"], r["integrity"]["partition"]), ("logs-fw.log-default:11", 11))
        self.assertEqual(r["data_stream"], {"type": "logs", "dataset": "fw.log", "namespace": "default"})

    def test_index_output_gives_only_a_sealed_copy(self):
        r, = self.calistir({"message": "ham"}, "h2", {"message": "yeni", "tur": "X"})
        self.assertEqual((r["message"], r["integrity"]["original"], r["integrity"]["source"]), ("ham", "ham", "logs-fw_a_x_ham-default:11"))
        self.assertEqual(r["@metadata"]["signap_hedef"], "h2")

    def test_dropping_integration_keeps_event_and_adds_copy(self):
        asil, k = self.calistir({"message": "{}", "data_stream": {"type": "logs", "dataset": "panw_cortex_xdr.alerts", "namespace": "a"}})
        self.assertNotIn("integrity", asil)
        self.assertEqual(k["integrity"]["source"], "logs-panw_cortex_xdr.alerts_ham-a:11")
        self.assertEqual(k["@metadata"]["signap_hedef"], "h1")

    def test_event_created_by_a_filter_is_still_sealed(self):
        r, = self.calistir({"message": "x"}, filtre={"[@metadata][signap_metin]": None, "message": "son hali"})
        self.assertEqual((r["integrity"]["original"], r["tags"]), ("son hali", ["signap_gec_metin"]))

    def test_full_seal_queue_lets_logs_through_unsealed(self):
        r, = self.calistir({"message": "x"}, valf=True)
        self.assertEqual((r.get("integrity"), r["tags"]), (None, ["signap_muhursuz"]))
        self.assertEqual(self.calistir({"message": "x"}, "h2", valf=True), [])


if __name__ == "__main__":
    unittest.main()
