"""logstash/sunucu: müşterinin mevcut Logstash hatlarına mühürleme ekleme, geri alma ve kurulum (sahte Logstash, SignaP ve systemctl ile)."""
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

LS = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "logstash"))
SN = os.path.join(LS, "sunucu")
sys.path[:0] = [SN, LS]
import es_alan          # noqa: E402
import hat_ekle         # noqa: E402
import lscl             # noqa: E402

AGENT = '''input { elastic_agent { port => 5044 } }
output { elasticsearch { hosts => ["https://es:9200"] data_stream => "true" password => "a}b#\\"c" } } # son "yorum'''
SYSLOG = '''# syslog {
input { tcp { port => 5514 codec => json { charset => "UTF-8" } } }
filter { if [message] =~ /^\\{"/ and [x] != '}' { drop {} } else if "a" in [tags] { mutate { add_field => { "[a][b]" => "1" "c" => "d" } } } }
output {
  if [a] { elasticsearch { hosts => "https://es:9200" index => "fw-%{+YYYY.MM.dd}" id => "x" } }
  else { file { path => "/tmp/x" } }
}
'''


class EklemeTest(unittest.TestCase):
    def ekle(self, **d):
        return hat_ekle.ekle(d, [(k, [k]) for k in sorted(d)], 2)

    def test_insert_is_reversible_and_idempotent(self):
        y, h = self.ekle(agent=AGENT, syslog=SYSLOG)
        self.assertEqual([x["tur"][0] for x in h], ["dogrudan", "kopya"])
        for k, m in (("agent", AGENT), ("syslog", SYSLOG)):
            self.assertNotEqual(y[k], m)
            self.assertEqual(hat_ekle.temizle(y[k]), m)
        self.assertEqual(self.ekle(**y)[0], y)

    def test_index_output_is_left_untouched(self):
        y, h = self.ekle(syslog=SYSLOG)
        self.assertIn('{ elasticsearch { hosts => "https://es:9200" index => "fw-%{+YYYY.MM.dd}" id => "x" }\n', y["syslog"])
        self.assertEqual(h[0]["tur"], ("kopya", "fw-"))
        self.assertIsNone(h[0]["asil"])

    def test_own_document_id_is_sealed_as_copy(self):
        for ek in ('document_id => "%{x}"', "action => index", 'pipeline => "p"'):
            _, h = self.ekle(a=AGENT.replace("hosts", ek + " hosts"))
            self.assertEqual(h[0]["tur"][0], "kopya", ek)

    def test_connection_settings_are_carried_over(self):
        _, h = self.ekle(agent=AGENT)
        self.assertIn('password => "a}b#\\"c"', h[0]["muhurlu"])
        self.assertIn('document_id => "%{[integrity][source]}:%{[integrity][seq]}"', h[0]["muhurlu"])

    def test_generated_configs_are_parsable(self):
        _, h = self.ekle(agent=AGENT, syslog=SYSLOG)
        d, yml = hat_ekle.signap_hatlari(h, 2, 10, ["https://s:9500/x"], "/q", {"seq": 1, "es": 8, "seal": 8})
        self.assertEqual(len(d), 6)
        for m in d.values():
            lscl.oku(m)
        self.assertIn('"bolum" => 11', d["signap-seq-1.conf"])
        self.assertEqual(yml.count("pipeline.id"), 6)

    def test_unreadable_config_changes_nothing(self):
        with self.assertRaises(hat_ekle.AyarHatasi) as x:
            self.ekle(a='output { elasticsearch { hosts => "x } }')
        self.assertIn("satır 1", str(x.exception))

    def test_example_pipelines(self):
        d = os.path.join(SN, "ornek-hatlar")
        f = {x: open(os.path.join(d, x), encoding="utf-8").read() for x in os.listdir(d)}
        self.assertEqual({x["tur"][0] for x in self.ekle(**f)[1]}, {"dogrudan"})


class SahteES:
    def __init__(self):
        self.sablon, self.alan, self.yazilan = {"template": {"settings": {"x": 1}, "mappings": {"properties": {"benim": {"type": "long"}}}}, "version": 3}, {"i-a": {}, "i-b": {"seq": "long", "source": "keyword"}, "i-c": {"source": "text"}}, []

    def __call__(self, m, y, g):
        if m == "PUT":
            self.yazilan.append(y)
            if "_component_template" in y:
                self.sablon = g
            else:
                self.alan[y.split("/")[1]].update({k: v["type"] for k, v in g["properties"]["integrity"]["properties"].items()})
            return 200, {}
        if "_component_template" in y:
            return 200, {"component_templates": [{"component_template": self.sablon}]}
        if y == "/_data_stream/logs-*":
            return 200, {"data_streams": [{"name": "logs-" + x, "template": "t", "indices": [{"index_name": "eski"}, {"index_name": "i-" + x}]} for x in "abc"]}
        if y == "/_index_template":
            return 200, {"index_templates": [{"name": "t", "index_template": {"composed_of": ["logs@custom"]}}]}
        if y == "/_ingest/pipeline":
            return 200, {"ozel": {"processors": [{"drop": {}}]}, "logs-x": {"_meta": {"managed": True}, "processors": [{"drop": {}}]}}
        ix = y.split("/")[1]
        return 200, {ix: {"mappings": {"integrity." + k: {"mapping": {k: {"type": v}}} for k, v in self.alan[ix].items()}}}


class EsAlanTest(unittest.TestCase):
    def test_adds_only_what_is_missing(self):
        es = SahteES()
        s = es_alan.uygula(es, True, lambda *_: None)
        self.assertEqual(es.yazilan, ["/_component_template/logs@custom", "/i-a/_mapping"])
        self.assertEqual((es.sablon["version"], es.sablon["template"]["settings"]), (3, {"x": 1}))
        self.assertEqual(set(es.sablon["template"]["mappings"]["properties"]), {"benim", "integrity"})
        self.assertEqual(es.alan["i-a"]["seq"], "long")
        self.assertTrue(any("logs-c" in x and "rollover" in x for x in s) and any("'ozel'" in x for x in s) and len(s) == 2, s)
        es.yazilan = []
        es_alan.uygula(es, True, lambda *_: None)
        self.assertEqual(es.yazilan, [])

    def test_check_does_not_write(self):
        es = SahteES()
        self.assertGreaterEqual(len(es_alan.uygula(es, False, lambda *_: None)), 3)
        self.assertEqual(es.yazilan, [])


class KurulumTest(unittest.TestCase):
    """kur.sh baştan sona. SignaP http ile taklit edilir (https doğrulaması ayrıca Logstash'indir)."""

    def setUp(self):
        self.t = t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        for d in ("etc/conf.d", "bin", "q", "seq", "yedek"):
            os.makedirs(os.path.join(t, d))
        shutil.copytree(LS, t + "/logstash")
        self.kit = t + "/logstash/sunucu"
        self.y("etc/conf.d/10-agent.conf", AGENT)
        self.y("etc/conf.d/20-syslog.conf", SYSLOG)
        self.y("etc/logstash.yml", "path.data: /x\n")
        self.yml = '# açıklama\n- pipeline.id: main\n  path.config: "%s/etc/conf.d/*.conf"\n' % t
        self.y("etc/pipelines.yml", self.yml)
        self.y("logstash/sunucu/signap-listener.crt", "x")
        self.y("bin/systemctl", "#!/bin/sh\necho $1 >> %s/servis\n" % t, 0o755)
        self.y("bin/chown", "#!/bin/sh\nexit 0\n", 0o755)
        self.y("bin/runuser", "#!/bin/sh\nshift 3\nexec \"$@\"\n", 0o755)
        self.y("bin/logstash", "#!/bin/sh\necho x >> %s/sinandi; [ -f %s/red ] && { echo '[ERROR] kotu ayar'; exit 1; }; echo 'Configuration OK'\n" % (t, t), 0o755)
        test = self

        class H(http.server.BaseHTTPRequestHandler):
            def cevap(self):
                if self.path.startswith("/_node"):
                    ids = re.findall(r"pipeline\.id: (\S+)", test.o("etc/pipelines.yml"))
                    b = {"pipelines": {i: {"events": {"in": 1}, "queue": {"events_count": 0}} for i in ids if not (os.path.exists(t + "/bozuk") and i == "signap-es-1")}}
                elif "_has_privileges" in self.path:
                    g = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["index"][0]
                    b = {"index": {n: {p: n not in test.yasak and not n.startswith(".") for p in g["privileges"]} for n in g["names"]}}
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps(b).encode())
                    return
                else:
                    b = {"sealing": {"partitions": test.bolumler}}
                self.send_response(200 if self.command == "GET" or self.headers.get("Authorization") == "Bearer TOK" else 401)
                self.end_headers()
                self.wfile.write(json.dumps(b).encode())
            do_GET = do_POST = cevap

            def log_message(self, *a):
                pass
        self.bolumler, self.yasak = [], set()
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(s.server_close)
        self.addCleanup(s.shutdown)
        self.port = s.server_address[1]
        p = self.o("logstash/sunucu/signap_logstash.py")
        self.y("logstash/sunucu/signap_logstash.py", p.replace('"https://%s:%s/api', '"http://%s:%s/api'))
        self.y("logstash/sunucu/ayar.json", json.dumps({"signap": "127.0.0.1", "portlar": str(self.port), "sunucu_no": 0, "serit": 2, "kuyruk": t + "/q", "seal_gb": 0, "es_gb": 0, "es_url": "", "es_ca": "-"}))
        self.once = self.agac()

    def y(self, ad, s, kip=0o644):
        with open(os.path.join(self.t, ad), "w", encoding="utf-8") as f:
            f.write(s)
        os.chmod(os.path.join(self.t, ad), kip)

    def o(self, ad):
        with open(os.path.join(self.t, ad), encoding="utf-8") as f:
            return f.read()

    def agac(self):
        return {x: self.o(x) for x in ("etc/conf.d/10-agent.conf", "etc/conf.d/20-syslog.conf", "etc/pipelines.yml")}

    def kur(self, komut, girdi="evet\n", tok="TOK"):
        t = self.t
        e = dict(os.environ, PATH=t + "/bin:" + os.environ["PATH"], LSETC=t + "/etc", LSBIN=t + "/bin/logstash", LSAPI="http://127.0.0.1:%d" % self.port,
                 YEDEK=t + "/yedek", SEQ=t + "/seq", BEKLE="1", ARA="0.05", BOSALT="1", SIGNAP_SINAMA="1", **{"TOK_%d" % self.port: tok})
        r = subprocess.run(["bash", self.kit + "/kur.sh", komut], input=girdi, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, env=e, encoding="utf-8")
        return r.returncode, r.stdout

    def test_plan_changes_nothing(self):
        kod, c = self.kur("plan")
        self.assertEqual(kod, 0, c)
        self.assertEqual(self.agac(), self.once)
        self.assertIn("aynı akışta doğrudan mühürlenir", c)
        self.assertIn("logs-<fw>_ham-default", c)
        self.assertNotIn("a}b#", c)

    def test_install_check_and_remove(self):
        kod, c = self.kur("kur")
        self.assertEqual(kod, 0, c)
        self.assertIn("KURULDU", c)
        self.assertIn("Bearer TOK", self.o("etc/signap/signap-seal-0.conf"))
        self.assertEqual(os.stat(self.t + "/etc/signap/signap-seal-0.conf").st_mode & 0o777, 0o640)
        self.assertEqual(self.kur("kontrol")[0], 0)
        kurulu = self.agac()
        self.assertEqual(self.kur("kur")[0], 0)                                   # yeniden kurulum aynı sonucu verir
        self.assertEqual(self.agac(), kurulu)
        kod, c = self.kur("geri-al")
        self.assertEqual(kod, 0, c)
        self.assertEqual(self.agac(), self.once)
        self.assertFalse(os.path.exists(self.t + "/etc/signap"))

    def test_new_output_added_later_is_reported(self):
        self.kur("kur")
        self.y("etc/conf.d/30-yeni.conf", 'output { elasticsearch { hosts => "x" data_stream => true } }\n')
        kod, c = self.kur("kontrol")
        self.assertEqual(kod, 1, c)
        self.assertIn("30-yeni.conf", c)
        for komut in ("kur", "kontrol"):
            kod, c = self.kur(komut)
            self.assertEqual(kod, 0, c)

    def test_failed_pipeline_is_rolled_back(self):
        self.y("bozuk", "")
        kod, c = self.kur("kur")
        self.assertNotEqual(kod, 0)
        self.assertIn("signap-es-1", c)
        self.assertIn("eski hatlar çalışıyor", c)
        self.assertEqual(self.agac(), self.once)

    def test_rejected_config_never_touches_logstash(self):
        self.y("red", "")
        kod, c = self.kur("kur")
        self.assertNotEqual(kod, 0)
        self.assertIn("kotu ayar", c)
        self.assertEqual(self.agac(), self.once)
        self.assertFalse(os.path.exists(self.t + "/servis"))

    def test_missing_write_privilege_stops_install(self):
        es = 'hosts => ["http://127.0.0.1:%d"] user => "ls" password => "${YOLYOK:p}"' % self.port
        self.y("etc/conf.d/10-agent.conf", AGENT.replace('hosts => ["https://es:9200"]', es).replace('password => "a}b#\\"c"', ""))
        self.y("etc/conf.d/20-syslog.conf", SYSLOG.replace('hosts => "https://es:9200"', es))
        once = self.agac()
        self.yasak = {"logs-fw_ham-default"}
        kod, c = self.kur("kur")
        self.assertNotEqual(kod, 0)
        self.assertIn("yok: logs-fw_ham-default", c)
        self.assertIn(".logs-endpoint", c)
        self.assertEqual(self.agac(), once)
        self.yasak = set()
        kod, c = self.kur("kur")
        self.assertEqual(kod, 0, c)

    def test_refusals(self):
        self.assertIn("vazgeçildi", self.kur("kur", "hayir\n")[1])
        self.assertIn("token'ı kabul etmedi", self.kur("kur", tok="YANLIS")[1])
        self.bolumler = [{"source": "logs-a-b", "partition": 1, "last_seq": 5}]
        self.assertIn("aynı sunucu numarasını", self.kur("kur")[1])
        self.bolumler = []
        self.y("etc/pipelines.yml", '- pipeline.id: m\n  config.string: "input {}"\n')
        self.assertIn("path.config", self.kur("kur")[1])
        self.y("etc/pipelines.yml", self.yml)
        self.y("etc/logstash.yml", "xpack.management.enabled: true\n")
        self.assertIn("Kibana", self.kur("kur")[1])
        self.assertEqual(self.agac(), self.once)
        self.assertFalse(os.path.exists(self.t + "/servis"))


if __name__ == "__main__":
    unittest.main()
