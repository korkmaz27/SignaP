"""Müşterinin Logstash hatlarına mühürlemeyi ekler ve birebir geri alır. Yalnızca metin üretir, dosyaya yazmaz.

Her elasticsearch çıktısı için:
  data stream'e yazıyorsa ("dogrudan"): loglar önce SignaP hattına gider, oradan aynı akışa numaralı olarak yazılır ve mühürlenir
  değilse ("kopya"): müşterinin çıktısına DOKUNULMAZ; ham kopya logs-<index adı>_ham-default akışına yazılır ve mühürlenir
"""
import json
import re

from lscl import AyarHatasi, oku

B, E = "\n# >>> SIGNAP-HAT (kur.sh ekledi; elle değiştirmeyin)\n", "\n# <<< SIGNAP-HAT\n"
SOK = re.compile(re.escape(B) + ".*?" + re.escape(E), re.S)
DIZIN = "/etc/logstash/signap"
HARIC = 'if [data_stream][type] in ["metrics", "traces"] or [data_stream][dataset] =~ /^elastic_agent/'
# Bağlantı ayarları dışında kalanlar: SignaP hattı kendi değerini verir
ATILAN = re.compile(r"^(index|action|document_id|document_type|routing|pipeline|parent|join_field|script.*|upsert|doc_as_upsert|scripted_upsert|"
                    r"version|version_type|retry_on_conflict|template.*|manage_template|ilm_.*|data_stream.*|id)$")
# Kaydın kimliğini ya da kaderini belirleyen ayarlar: numara verilemez, kopya gerekir
OZEL = ("document_id", "routing", "pipeline", "script", "upsert", "doc_as_upsert", "scripted_upsert", "version", "join_field", "index")


def temizle(metin):
    return SOK.sub("", metin)


def sar(s):
    return B + s + E


def tur_belirle(ek):
    """-> ("dogrudan", tip, tür, namespace, yönlendirme) ya da ("kopya", ad şablonu), neden"""
    neden = ["%s ayarı var" % a for a in OZEL if a in ek.ayar]
    if ek.deger("data_stream", "").lower() != "true":
        neden = ["data stream'e yazmıyor"]
    if ek.deger("action", "create") != "create":
        neden.append("action create değil")
    if not neden:
        return ("dogrudan", ek.deger("data_stream_type", "logs"), ek.deger("data_stream_dataset", "generic"),
                ek.deger("data_stream_namespace", "default"), ek.deger("data_stream_auto_routing", "true").lower()), ""
    ad = ek.deger("index") or ("%{[data_stream][dataset]}" if ek.deger("data_stream", "").lower() == "true" else "logstash")
    ad = re.sub(r"%\{\+[^}]*\}|%\{\[@metadata\]\[version\]\}|%\{\{[^}]*\}\}", "", ad)       # tarih ve sürüm atılır: her gün yeni kaynak oluşmasın
    return ("kopya", ad), ", ".join(neden)


def es_blok(metin, ek, ekler, girinti="      "):
    satir = []
    for ad, a in sorted(ek.ayar.items(), key=lambda x: x[1][1]):
        if len(a) == 4:
            raise AyarHatasi("elasticsearch çıktısında %s iki kez yazılmış" % ad)
        if not ATILAN.match(ad):
            satir.append("%s => %s" % (ad, a[0]))
    return "elasticsearch {\n" + "".join(girinti + "  " + s + "\n" for s in satir + ekler) + girinti + "}"


def ekle(dosyalar, hatlar, serit, message_yeter=False):
    """dosyalar: {yol: metin}; hatlar: [(pipeline id, [yol, ...] Logstash'in okuduğu sırada)]
    -> ({yol: yeni metin}, [hedef])   hedef: {no, tur, neden, yol, satir, dogrudan_blok, muhurlu_blok}"""
    temiz = {y: temizle(m) for y, m in dosyalar.items()}
    okunan = {}
    for y, m in temiz.items():
        if ">>> SIGNAP-HAT" in m:
            raise AyarHatasi("%s: SignaP satırları elle değiştirilmiş" % y)
        try:
            okunan[y] = oku(m)
        except AyarHatasi as h:
            raise AyarHatasi("%s: %s" % (y, h))
    hedefler, ekleme = [], {y: [] for y in dosyalar}
    for y in sorted(temiz):
        for ek in okunan[y]:
            if ek.bolum != "output" or ek.ad != "elasticsearch":
                continue
            m, no = temiz[y], "h%d" % (len(hedefler) + 1)
            tur, neden = tur_belirle(ek)
            h = {"no": no, "tur": tur, "neden": neden, "yol": y, "satir": m.count("\n", 0, ek.bas) + 1, "ayar": {a: v[0] for a, v in ek.ayar.items()},
                 "agent": any(e.ad in ("elastic_agent", "beats") for x in okunan.values() for e in x if e.bolum == "input"),
                 "muhurlu": es_blok(m, ek, ['data_stream => "false"', 'index => "%{[data_stream][type]}-%{[data_stream][dataset]}-%{[data_stream][namespace]}"',
                                            'action => "create"', 'document_id => "%{[integrity][source]}:%{[integrity][seq]}"',
                                            "manage_template => false", "ilm_enabled => false"]),
                 "asil": None}
            gonder = "".join("%sif [@metadata][signap_hat] == %d { pipeline { send_to => [\"signap_%s_%d\"] } }\n" % ("else " if s else "", s, no, s) for s in range(serit))
            gonder += 'else { pipeline { send_to => ["signap_%s_0"] } }' % no
            if tur[0] == "dogrudan":
                yalin = [(a, v[0]) for a, v in sorted(ek.ayar.items(), key=lambda x: x[1][1]) if a != "id"]
                h["asil"] = "elasticsearch {\n" + "".join("        %s => %s\n" % x for x in yalin) + "      }"
                ekleme[y] += [(ek.bas, sar(HARIC + " {")), (ek.son, sar("} else {\n" + gonder + "\n}"))]
            else:
                ekleme[y].append((ek.son, sar(HARIC + " { } else {\n" + gonder + "\n}")))
            hedefler.append(h)
    if hedefler:
        yk = 'filter { ruby { path => "%s/muhur.rb" script_params => { "mod" => "yakala"%s } } }' % (DIZIN, ' "message_yeter" => true' if message_yeter else "")
        hat = "filter { ruby { init => \"@n = java.util.concurrent.atomic.AtomicLong.new(0)\" code => \"event.set('[@metadata][signap_hat]', @n.incrementAndGet %% %d)\" } }" % serit
        bas, son = set(), set()
        for pid, yollar in hatlar:
            cikti = {ek.ad for y in yollar for ek in okunan[y] if ek.bolum == "output"}
            if cikti & {"elasticsearch", "pipeline"}:
                bas.add(yollar[0])
            if "elasticsearch" in cikti:
                son.add(yollar[-1])
        for y in bas:
            ekleme[y].append((0, sar(yk)))
        for y in son:
            ekleme[y].append((len(temiz[y]), sar(hat)))
    yeni = {}
    for y, m in temiz.items():
        for yer, s in sorted(ekleme[y], key=lambda x: x[0], reverse=True):
            m = m[:yer] + s + m[yer:]
        if temizle(m) != temiz[y]:
            raise AyarHatasi("%s: geri alma sınaması tutmadı" % y)
        oku(m)
        yeni[y] = m
    return yeni, hedefler


def signap_hatlari(hedefler, serit, bolum0, urls, kuyruk, gb, dogrudan=(), haric=("elastic_agent*",), message_yeter=False):
    """-> ({dosya adı: metin}, pipelines.yml parçası)"""
    d, yml = {}, []

    def hat(pid, isci, batch, boy, sirali, ecs=None):
        yml.append('- pipeline.id: %s\n  path.config: "%s/%s.conf"\n  pipeline.workers: %d\n  pipeline.batch.size: %d\n  pipeline.batch.delay: 200\n' % (pid, DIZIN, pid, isci, batch)
                   + ("  pipeline.ordered: true\n" if sirali else "") + '  queue.type: persisted\n  queue.max_bytes: %dgb\n  path.queue: "%s"\n' % (boy, kuyruk))
    hj = " ".join('"%s" => [ %s ]' % (h["no"], ", ".join(json.dumps(x, ensure_ascii=False) for x in h["tur"])) for h in hedefler)
    for s in range(serit):
        gir = "".join('  pipeline { address => "signap_%s_%d" add_field => { "[@metadata][signap_hedef]" => "%s" } }\n' % (h["no"], s, h["no"]) for h in hedefler)
        d["signap-seq-%d.conf" % s] = '''input {
%s}
filter {
  ruby { path => "%s/muhur.rb" script_params => {
    "mod" => "karar"
    "hedefler" => { %s }
    "haric" => [ %s, "-" ]
    "dogrudan" => [ %s ]
    "kopya_dosyasi" => "%s/kopya_turleri.txt"
    "skip" => { "microsoft_exchange_server." => "\\A[^0-9]" }%s
  } }
  ruby { path => "%s/seq.rb" script_params => { "bolum" => %d "queue_dir" => "%s/signap-seal-%d" "queue_max_bytes" => %d } }
}
output {
  if [integrity][seq] { pipeline { send_to => ["signap_es_%d", "signap_seal_%d"] } }
  else { pipeline { send_to => ["signap_es_%d"] } }
}
''' % (gir, DIZIN, hj, ", ".join('"%s"' % x for x in haric), ", ".join('"%s"' % x for x in list(dogrudan) + ["-"]), DIZIN,
       '\n    "message_yeter" => true' if message_yeter else "", DIZIN, bolum0 + s, kuyruk, s, gb["seal"] * 2 ** 30, s, s, s)
        govde = ""
        for n, h in enumerate(hedefler):
            govde += '  %sif [@metadata][signap_hedef] == "%s" {\n    if [integrity][seq] {\n      %s\n    }' % ("else " if n else "", h["no"], h["muhurlu"])
            govde += (" else {\n      %s\n    }" % h["asil"] if h["asil"] else "") + "\n  }\n"
        d["signap-es-%d.conf" % s] = 'input { pipeline { address => "signap_es_%d" } }\noutput {\n%s}\n' % (s, govde)
        d["signap-seal-%d.conf" % s] = '''input { pipeline { address => "signap_seal_%d" } }
filter {
  mutate { rename => { "[integrity][original]" => "[event][original]" } }
  prune { whitelist_names => [ "^integrity$", "^event$" ] }
}
output {
  http {
    url => "%s"
    ssl_certificate_authorities => ["%s/signap-listener.crt"]
    ssl_verification_mode => "full"
    http_method => "post"
    format => "json_batch"
    headers => { "Authorization" => "Bearer __TOKEN_%d__" }
    retry_failed => true
    retryable_codes => [401, 429, 500, 502, 503, 504]
    request_timeout => 120
    pool_max => 4
  }
}
''' % (s, urls[s % len(urls)], DIZIN, s % len(urls))
        hat("signap-seq-%d" % s, 1, 1000, gb["seq"], True)
        hat("signap-es-%d" % s, 4, 1000, gb["es"], False)
        hat("signap-seal-%d" % s, 1, 1000, gb["seal"], True)
    return d, "\n".join(yml)
