#!/usr/bin/env python3
"""kubectl olan sunucuda: ECK (Kubernetes) üzerindeki Logstash'i SignaP'a bağlar. Önce README.md'yi okuyun.
  export SIGNAP=<SignaP adresi>:9500  DUGUM=<deneme pod'unun çalışacağı sunucu>  DISK=<storage class>
  python3 eck_signap.py hazirlik             token ve sertifikayı Kubernetes'e koyar (token ekrandan sorulur, görünmez)
  python3 eck_signap.py deneme <kaynaklar>   AYRI bir Logstash (signap-deneme) kurar: canlı ayarın DEĞİŞTİRİLMİŞ halini örnek kayıtlarla
                                               çalıştırır, ayrı bir ad alanına yazar; canlı Logstash'e ve canlı akışlara dokunmaz
  python3 eck_signap.py deneme-sil           deneme Logstash'ini kaldırır
  python3 eck_signap.py plan  <kaynaklar>    canlı ayarın yeni halini üretir, farkı gösterir, API sunucusunda sınar; HİÇBİR ŞEY DEĞİŞTİRMEZ
  python3 eck_signap.py uygula               son planı uygular (podlar SIRAYLA yeniden başlar)
  python3 eck_signap.py geri-al              canlı ayarı plandan önceki haline döndürür (MÜHÜRLEME TAMAMEN KAPANIR)
  python3 eck_signap.py es-hazirla           Elasticsearch'te integrity alanlarını tanımlar (bir kez; mevcut şablon korunur)
  python3 eck_signap.py es-kontrol           aynı şeyi yalnızca denetler; hiçbir şeyi değiştirmez
OTOMATİK MÜHÜR (SignaP bağlandıktan sonra): Logstash'ten geçen yeni kaynaklar ayar gerekmeden mühürlenir
  python3 eck_signap.py deneme-otomatik      yeni ayarı AYRI bir Logstash'te örnek kayıtlarla sınar
  python3 eck_signap.py plan-otomatik        farkı gösterir; HİÇBİR ŞEY DEĞİŞTİRMEZ
  python3 eck_signap.py uygula-otomatik      son otomatik planı uygular (podlar SIRAYLA yeniden başlar)
  python3 eck_signap.py geri-al-otomatik     kaynak listeli hale döner; mühürleme SÜRER
HIZLANDIRMA (kuyruk birikirse)
  python3 eck_signap.py plan-hiz 1           yalnızca ayar: daha büyük paketler, signap-es'e 4 işçi; HİÇBİR ŞEY DEĞİŞTİRMEZ
  python3 eck_signap.py deneme-hiz           ikinci mühür şeridini AYRI bir Logstash'te örnek kayıtlarla sınar
  python3 eck_signap.py plan-hiz 2           1'e ek olarak ikinci mühür şeridi (ayrı seq, es, seal kuyrukları; bölüm 10 ve 11)
  python3 eck_signap.py uygula-hiz           son hız planını uygular (plan, podların yeniden başlayıp başlamayacağını yazar)
  python3 eck_signap.py geri-al-hiz          ayarı eski haline döndürür; ikinci şerit açıldıysa yalnızca ona log göndermeyi keser,
                                               kuyruğundakiler işlenmeye devam eder (hiç kayıt kaybolmaz)
<kaynaklar>: otomatik (ÖNERİLEN: yeni türler dahil hepsi), tek tek ad (wallix.bastion cisco_ise.log ...) ya da grup: kucuk | syslog | agent | hepsi
"""
import base64, copy, difflib, getpass, json, os, re, subprocess, sys, time

NS, AD, SIGNAP = os.environ.get("NS", "elastic-system"), os.environ.get("AD", "logstash"), os.environ.get("SIGNAP", "")
HERE = os.path.dirname(os.path.abspath(__file__))
Y = os.path.join(HERE, "cikti"); ONCE, YENI = os.path.join(Y, "onceki.json"), os.path.join(Y, "yeni.json")
KUCUK = ("wallix.bastion", "manageengine.adaudit", "forcepoint.dlp", "cisco_ise.log")
SYSLOG = KUCUK + ("panw.custom", "panw.panos", "fortinet_fortigate.log")                      # panw pipeline'ı
AGENT = ("system.security", "system.application", "system.system", "windows.powershell", "windows.powershell_operational", "windows.sysmon_operational",
         "system.syslog", "system.auth", "iis.access", "iis.error", "nginx.access", "auditd.log", "auditd_manager.auditd",
         "microsoft_exchange_server.messagetracking")                                          # agent pipeline'ı
GRUP = {"kucuk": KUCUK, "syslog": SYSLOG, "agent": AGENT, "hepsi": SYSLOG + AGENT}
OTO_ONCE, OTO_YENI = os.path.join(Y, "onceki-otomatik.json"), os.path.join(Y, "yeni-otomatik.json")
HIZ_ONCE, HIZ_YENI = os.path.join(Y, "onceki-hiz.json"), os.path.join(Y, "yeni-hiz.json")
YOGUN = ("panw.custom", "fortinet_fortigate.log", "panw.panos", "system.security")             # iki şeride bölünenler; küçükler ilk şeritte kalır
OTO_HARIC = ("elastic_agent*",)                                                                # agent'ın kendi çalışma kayıtları
BELLEK = os.environ.get("BELLEK", "3584Mi")
# Deneme pod'u yalnızca bu sunucuda çalışır: canlı Elasticsearch/Logstash'in belleğine yük olmasın
DUGUM, DISK = os.environ.get("DUGUM", ""), os.environ.get("DISK", "")
AZ = {"signap-seq": 512, "signap-es": 1024, "signap-seal": 2048}                               # MB; yalnızca küçük kaynaklar


def k(*a, girdi=None, izin=False):
    r = subprocess.run(["kubectl", "-n", NS, *a], input=girdi, capture_output=True, text=True)
    if r.returncode and not izin: sys.exit(f"HATA: kubectl {' '.join(a[:4])}\n{r.stderr.strip()[:1500]}")
    return r.stdout if r.returncode == 0 else ""


def signap_pipelines(hosts, mb):
    ortak = f'''hosts => {hosts}
      user => "${{ECK_ES_USER}}"
      password => "${{ECK_ES_PASSWORD}}"
      ssl_certificate_authorities => [ "${{ECK_ES_SSL_CERTIFICATE_AUTHORITY}}" ]'''
    es = f'''input {{ pipeline {{ address => "signap_es" }} }}
output {{
  if [integrity][seq] {{
    elasticsearch {{
      {ortak}
      data_stream => "false"
      index => "%{{[data_stream][type]}}-%{{[data_stream][dataset]}}-%{{[data_stream][namespace]}}"
      action => "create"
      document_id => "%{{[integrity][source]}}:%{{[integrity][seq]}}"
      manage_template => false
      ilm_enabled => false
    }}
  }} else {{
    elasticsearch {{
      {ortak}
      data_stream => "true"
    }}
  }}
}}
'''
    seal = f'''input {{ pipeline {{ address => "signap_seal" }} }}
filter {{
  mutate {{ rename => {{ "[integrity][original]" => "[event][original]" }} }}
  prune {{ whitelist_names => [ "^integrity$", "^event$" ] }}
}}
output {{
  http {{
    url => "https://{SIGNAP}/api/ingest/logstash"
    ssl_certificate_authorities => ["/usr/share/logstash/signap/listener.crt"]
    ssl_verification_mode => "full"
    http_method => "post"
    format => "json_batch"
    headers => {{ "Authorization" => "Bearer ${{SIGNAP_TOKEN}}" }}
    retry_failed => true
    retryable_codes => [401, 429, 500, 502, 503, 504]
    request_timeout => 120
    pool_max => 4
  }}
}}
'''
    seq = f'''input {{ pipeline {{ address => "signap_seq" }} }}
filter {{ ruby {{ path => "/usr/share/logstash/signap/seq.rb" script_params => {{ "queue_max_bytes" => {mb["signap-seal"] * 1048576} }} }} }}
output {{
  if [integrity][seq] {{ pipeline {{ send_to => ["signap_es", "signap_seal"] }} }}
  else {{ pipeline {{ send_to => ["signap_es"] }} }}
}}
'''
    def p(ad, cfg, w, batch, sirali):
        d = {"pipeline.id": ad, "config.string": cfg, "pipeline.workers": w, "pipeline.batch.size": batch,
             "queue.type": "persisted", "queue.max_bytes": f"{mb[ad]}mb", "queue.page_capacity": "32mb"}
        if sirali: d["pipeline.ordered"] = True
        return d
    out = [p("signap-seq", seq, 1, 500, True), p("signap-es", es, 2, 500, False), p("signap-seal", seal, 1, 500, True)]
    out[1].update({"dead_letter_queue.enable": True, "dead_letter_queue.max_bytes": "512mb"})
    return out


def pod_ekle(spec, bellek=None, cm="signap-logstash"):
    """token (env) + seq.rb ve sertifika (dosya) podlara verilir"""
    c = next(x for x in spec["podTemplate"]["spec"]["containers"] if x["name"] == "logstash")
    c.setdefault("env", []).append({"name": "SIGNAP_TOKEN", "valueFrom": {"secretKeyRef": {"name": "signap-token", "key": "token"}}})
    c.setdefault("volumeMounts", []).append({"name": "signap", "mountPath": "/usr/share/logstash/signap", "readOnly": True})
    spec["podTemplate"]["spec"].setdefault("volumes", []).append({"name": "signap", "configMap": {"name": cm}})
    if bellek:
        r = c.setdefault("resources", {})
        for t in ("limits", "requests"): r.setdefault(t, {})["memory"] = bellek


def bir(s, a, b):
    if s.count(a) != 1: sys.exit(f"HATA: canlı ayarda beklenen satır {s.count(a)} kez bulundu (1 olmalı), ayar değişmiş olabilir:\n  {a}")
    return s.replace(a, b)


def panw_degistir(cfg, kaynaklar):
    """Satır aynen girişte kopyalanır; seçilen kaynaklar mühür yoluna, diğerleri eskisi gibi ES'e gider."""
    a = 'mutate { remove_field => ["[event][original]", "@version"] }'
    cfg = bir(cfg, a, a + '\n  mutate { copy => { "message" => "[integrity][original]" } }   # SignaP')
    a = 'mutate { add_field => { "[data_stream][type]" => "logs" } }'
    kosul = " and ".join(f'[data_stream][dataset] != "{x}"' for x in kaynaklar)
    cfg = bir(cfg, a, a + f'\n  if {kosul} {{ mutate {{ remove_field => ["[integrity]"] }} }}   # SignaP: yalnızca seçilen kaynaklar')
    return cikis_sar(cfg)


def agent_degistir(cfg, kaynaklar):
    """Seçilen kaynaklar için mühürlenecek metin hazırlanır; diğerleri aynen ES'e gider."""
    if cfg.count("\noutput {") != 1 or "\nfilter {" in cfg: sys.exit("HATA: agent pipeline'ı beklenen biçimde değil, ayar değişmiş olabilir")
    ds = ", ".join(f'"{x}"' for x in kaynaklar)
    f = f'''\nfilter {{   # SignaP
  ruby {{ path => "/usr/share/logstash/signap/ham.rb" script_params => {{
    "datasets" => [ {ds}, "-" ]
    "skip" => {{ "microsoft_exchange_server.messagetracking" => "\\A[^0-9]" }}
  }} }}
}}'''
    return cikis_sar(cfg.replace("\noutput {", f + "\noutput {"))


def cikis_sar(cfg):
    i = cfg.rfind("\noutput {"); m = re.match(r"\noutput \{\n(.*)\n\}\s*\Z", cfg[i:], re.S)
    if i < 0 or not m or m[1].count("elasticsearch {") != 1: sys.exit("HATA: çıkış bölümü beklenen biçimde değil")
    ic = "\n".join("  " + l for l in m[1].split("\n"))
    return cfg[:i] + '\noutput {\n  if [integrity][original] {\n    pipeline { send_to => ["signap_seq"] }\n  } else {\n' + ic + "\n  }\n}\n"


def otomatik_degistir(pipelines):
    """Kaynak listesi yerine: istisnalar dışında hepsi mühürlenir. Beklenen satırlar birebir bulunmazsa durur."""
    for ad, desen, yeni in (
            ("panw", r'\n  if \[data_stream\]\[dataset\] != "[^\n]*# SignaP: yalnızca seçilen kaynaklar(?=\n)', "\n  # SignaP: bu pipeline'daki bütün kaynaklar mühürlenir"),
            ("agent", r'\n  ruby \{ path => "/usr/share/logstash/signap/ham\.rb" script_params => \{\n.*?\n  \} \}(?=\n)', f'''
  ruby {{ path => "/usr/share/logstash/signap/muhur.rb" script_params => {{
    "haric" => [ {", ".join(f'"{x}"' for x in OTO_HARIC)}, "-" ]
    "dogrudan" => [ {", ".join(f'"{x}"' for x in AGENT)} ]
    "kopya_dosyasi" => "/usr/share/logstash/signap/kopya_turleri.txt"
    "skip" => {{ "microsoft_exchange_server.messagetracking" => "\\A[^0-9]" }}
  }} }}''')):
        p = next((p for p in pipelines if p.get("pipeline.id") == ad), None)
        cfg, n = re.subn(desen, lambda _: yeni, p["config.string"] if p else "", flags=re.S)
        if n != 1: sys.exit(f"HATA: {ad} pipeline'ında SignaP satırı {n} kez bulundu (1 olmalı). Otomatik mühür zaten açık olabilir ya da ayar değişmiş.")
        p["config.string"] = cfg


def degistir(pipelines, kaynaklar):
    for ad, liste, f in (("panw", SYSLOG, panw_degistir), ("agent", AGENT, agent_degistir)):
        sec = [x for x in kaynaklar if x in liste]
        p = next((p for p in pipelines if p.get("pipeline.id") == ad), None)
        if sec and not p: sys.exit(f"HATA: {ad} pipeline'ı yok")
        if sec: p["config.string"] = f(p["config.string"], sec)


def betikler(ad):
    crt = json.loads(k("get", "configmap", "signap-logstash", "-o", "json"))["data"]["listener.crt"]
    betik_yaz(ad, crt)


def betik_oku(f):
    """muhur.rb ve kopya_turleri.txt bütün kurulumlarda ortaktır (üst klasör)"""
    d = HERE if os.path.exists(os.path.join(HERE, f)) else os.path.dirname(HERE)
    return open(os.path.join(d, f), encoding="ascii").read()


def betik_yaz(ad, crt):
    oku = betik_oku
    o = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": ad, "namespace": NS}, "data": {"seq.rb": oku("seq.rb"), "ham.rb": oku("ham.rb"), "muhur.rb": oku("muhur.rb"), "seq2.rb": oku("seq2.rb"), "kopya_turleri.txt": oku("kopya_turleri.txt"), "listener.crt": crt}}
    return k("apply", "--server-side", "--force-conflicts", "-f", "-", girdi=json.dumps(o)).strip()


def canli():
    d = json.loads(k("get", "logstash", AD, "-o", "json"))
    d.pop("status", None); m = d["metadata"]
    an = {x: v for x, v in (m.get("annotations") or {}).items() if "association.k8s.elastic.co" not in x and "last-applied" not in x}
    d["metadata"] = {"name": m["name"], "namespace": m["namespace"], **({"annotations": an} if an else {}), **({"labels": m["labels"]} if m.get("labels") else {})}
    return d


def bayt(s):
    m = re.match(r"(\d+)\s*([kmgt]?)i?b?\Z", str(s).lower()); return int(m[1]) * 1024 ** " kmgt".index(m[2] or " ")


def hazir_mi():
    if not k("get", "secret", "signap-token", "-o", "name", izin=True) or not k("get", "configmap", "signap-logstash", "-o", "name", izin=True):
        sys.exit("HATA: önce: python3 eck_signap.py hazirlik")


def hazirlik():
    host, port = SIGNAP.split(":")
    r = subprocess.run(["openssl", "s_client", "-connect", SIGNAP, "-showcerts"], input="", capture_output=True, text=True, timeout=20)
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n", r.stdout, re.S)
    if not m: sys.exit(f"HATA: {SIGNAP} yanıt vermiyor. SignaP > Veri Entegrasyonu'nda {port} portu 'TLS ile dinle' açık mı?")
    t = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-ext", "subjectAltName"], input=m[0], capture_output=True, text=True).stdout
    if f"IP Address:{host}" not in t: sys.exit(f"HATA: SignaP sertifikasında {host} yok:\n{t}")
    print("SignaP dinleyici sertifikası:", re.search(r"Fingerprint=(\S+)", t)[1])
    print("  SignaP sunucusunda aynı mı?  openssl x509 -noout -fingerprint -sha256 -in /opt/signap/integrity_verifier/data/sealer/tls/listener.crt")
    if input("  Aynıysa 'evet' yazın: ").strip() != "evet": sys.exit("Durduruldu.")
    tok = getpass.getpass(f"{port} portunun token'ı (SignaP > Veri Entegrasyonu > Token > Kopyala): ").strip()
    if not re.fullmatch(r"[\w.~+/=-]{16,}", tok): sys.exit("HATA: token beklenen biçimde değil")
    import ssl, urllib.error, urllib.request
    ctx = ssl.create_default_context(cadata=m[0])
    try:
        c = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)).open(urllib.request.Request(
            f"https://{SIGNAP}/api/ingest/logstash", data=b"[]", headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"}), timeout=15).status
    except urllib.error.HTTPError as e: c = e.code
    except OSError as e: sys.exit(f"HATA: {e}")
    if c != 200: sys.exit(f"HATA: SignaP HTTP {c} döndü (401 = token yanlış)")
    print("  token kabul edildi")
    print("  " + k("apply", "--server-side", "--force-conflicts", "-f", "-", girdi=json.dumps({"apiVersion": "v1", "kind": "Secret",
        "metadata": {"name": "signap-token", "namespace": NS}, "data": {"token": base64.b64encode(tok.encode()).decode()}})).strip())
    print("  " + betik_yaz("signap-logstash", m[0]))
    print("TAMAM. Sıradaki: python3 eck_signap.py deneme <kaynak>")


def ornekler(etiket):
    t = time.time(); simdi = time.strftime("%Y-%m-%dT%H:%M:%S+03:00", time.gmtime(t + 10800)); sys_ = time.strftime("%b %d %H:%M:%S", time.gmtime(t + 10800))
    utc = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(t)); g = time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(t + 10800)); iis = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t))
    son = f"signap-deneme-{etiket} ğüşıöç"
    pan = f"1,{g},001,TRAFFIC,end,2562,{g},10.0.0.1,10.0.0.2,0.0.0.0,0.0.0.0,signap-deneme,,,web,vsys1,in,out,e1,e2,log,{g},1,1,50000,443,0,0,0x0,tcp,allow,100,50,50,2,{g},1,any,,1,0x0,TR,TR,,1,1,aged-out"
    satir = {
        "wallix.bastion": f'<134>1 {simdi} bastion01 sshproxy 100 - - [SSH Session] type="SESSION_ESTABLISHED_SUCCESSFULLY" user="deneme@ornek" client_ip="10.0.0.1" note="{son}"',
        "manageengine.adaudit": f"<14>{sys_} adaudit01 ADAuditPlus [ USERNAME = Deneme ] [ EVENT_TYPE_TEXT = Success ] [ TIME_GENERATED = {int(t)} ] [ REMARKS = {son} ]",
        "forcepoint.dlp": f"<14>{sys_} dlp01 CEF:0|Forcepoint|Forcepoint DLP|8.9|1|DLP|5| act=Blocked loginName=Deneme cat=Test msg={son}",
        "cisco_ise.log": f"<181>{sys_} ise01 CISE_Passed_Authentications 0000000001 1 0 {simdi[:10]} {simdi[11:19]}.000 +03:00 0000000001 5200 NOTICE Passed-Authentication: Authentication succeeded, ConfigVersionId=1, UserName=signap-deneme,",
        "panw.custom": f'<14>{sys_} FW01 Palo Alto Networks|datetime={g}|type=TRAFFIC|src=10.0.0.1|dst=10.0.0.2|proto=TCP|miscellaneous="{son}"',
        "panw.panos": f"<14>{sys_} FW02 {pan}",
        "fortinet_fortigate.log": f'<189>date={simdi[:10]} time={simdi[11:19]} devname="FG01" devid="FG1" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.0.0.1 dstip=10.0.0.2 action="accept" msg="{son}"',
        "syslog.unmatched": f"<14>{sys_} makine01 uygulama: taninmayan satir {son}"}
    win = lambda ds, kanal, kod: {"@timestamp": utc, "host": {"name": "signap-deneme"}, "event": {"code": str(kod), "provider": "signap-deneme"}, "message": f"okunur mesaj {son}",
                                  "winlog": {"channel": kanal, "event_id": str(kod), "record_id": "1", "computer_name": "signap-deneme", "event_data": {"SubjectUserName": "deneme", "Not": son}}}
    met = lambda m: {"@timestamp": utc, "host": {"name": "signap-deneme"}, "log": {"file": {"path": "/deneme"}}, "message": m}
    olay = {
        "system.security": win("", "Security", 4624), "system.application": win("", "Application", 1000), "system.system": win("", "System", 7036),
        "windows.powershell": win("", "Windows PowerShell", 400), "windows.powershell_operational": win("", "Microsoft-Windows-PowerShell/Operational", 4104),
        "windows.sysmon_operational": win("", "Microsoft-Windows-Sysmon/Operational", 1),
        "system.syslog": met(f"{sys_} makine01 uygulama[10]: {son}"), "system.auth": met(f"{sys_} makine01 sshd[10]: Failed password for invalid user deneme from 10.0.0.1 port 50000 ssh2"),
        "iis.access": met(f"{iis} 10.0.0.2 GET /signap-deneme - 443 - 10.0.0.1 curl - 200 0 0 5"), "iis.error": met(f"{iis} 10.0.0.1 50000 10.0.0.2 443 HTTP/1.1 GET /signap-deneme - 400 - Hostname -"),
        "nginx.access": met(f'10.0.0.1 - - [{time.strftime("%d/%b/%Y:%H:%M:%S", time.gmtime(t))} +0000] "GET /signap-deneme HTTP/1.1" 200 1 "-" "curl"'),
        "auditd.log": met(f'type=USER_LOGIN msg=audit({t:.3f}:1): pid=1 uid=0 msg=signap-deneme'),
        "auditd_manager.auditd": {"@timestamp": utc, "host": {"name": "signap-deneme"}, "auditd": {"message_type": "user_login", "sequence": 1, "result": "success"}, "event": {"action": "logged-in", "kind": "event"}},
        "microsoft_exchange_server.messagetracking": met(f"{utc},10.0.0.1,istemci,10.0.0.2,sunucu,signap-deneme,,SMTP,RECEIVE,1,<deneme>,1,a@b.c,,100,1,,,{son},a@b.c")}
    for d, o in olay.items(): o["data_stream"] = {"type": "logs", "dataset": d, "namespace": "x"}
    olay["cisco_deneme"] = {**met(f"mühürlenmeyen kaynak {son}"), "data_stream": {"type": "logs", "dataset": "signapdeneme.diger", "namespace": "x"}}
    return satir, olay


def deneme(kaynaklar, oto=False, hiz=False):
    if not (oto or hiz): kaynaklar = kaynak_kontrol(kaynaklar)
    hazir_mi(); c = canli(); etiket = time.strftime("%H%M%S"); ns = "signapdeneme" + etiket
    pl = copy.deepcopy(c["spec"]["pipelines"]); satir, olay = ornekler(etiket)
    if oto:
        otomatik_degistir(pl); kaynaklar = ["wallix.bastion", "iis.access", "system.security"]
        met = olay["iis.access"]; x = {"external_id": etiket, "severity": "low", "alert_id": etiket, "description": f"signap-deneme {etiket}", "events": {"event_id": etiket, "event_timestamp": int(time.time() * 1000), "event_type": "Network Connections"}}
        yeni_olay = lambda ds, m: {**met, "message": m, "data_stream": {"type": "logs", "dataset": ds, "namespace": "x"}}
        olay = {**{a: olay[a] for a in kaynaklar if a in olay}, "yeni": yeni_olay("signapdeneme.yeni", f"listede olmayan yeni kaynak {etiket} ğüşıöç"),
                "xdr": yeni_olay("panw_cortex_xdr.alerts", json.dumps(x)), "ea": yeni_olay("elastic_agent.filebeat", f"agent kaydı {etiket}")}
    elif hiz: kaynaklar = ["wallix.bastion", "system.application", *YOGUN]; serit_ekle(pl)
    else: degistir(pl, kaynaklar)
    al = lambda ad: next(p for p in pl if p.get("pipeline.id") == ad)["config.string"]
    hosts = re.search(r"hosts => (\[.*?\])", al("panw"))[1]
    son = f'\nfilter {{ mutate {{ replace => {{ "[data_stream][namespace]" => "{ns}" }} }} }}'; dpl, beklenen = [], {}
    if any(x in SYSLOG for x in kaynaklar):
        sec = [a for a in satir if a in kaynaklar] + ([] if hiz else ["syslog.unmatched"]); cfg = al("panw"); a, o = cfg.index("\nfilter {"), cfg.rfind("\noutput {")
        dpl.append(("deneme-panw", "input { generator { count => 500 lines => [\n" + ",\n".join(f"  '{satir[x]}'" for x in sec) + "\n] } }" + cfg[a:o] + son + cfg[o:]))
        beklenen.update({x: x in kaynaklar for x in sec})
    if any(x in AGENT for x in kaynaklar):
        sec = [a for a in olay if a in kaynaklar] + (["yeni", "xdr", "ea"] if oto else [] if hiz else ["cisco_deneme"]); cfg = al("agent"); a, o = cfg.index("\nfilter {"), cfg.rfind("\noutput {")
        dpl.append(("deneme-agent", "input { generator { codec => json count => 500 lines => [\n" + ",\n".join("  '" + json.dumps(olay[x], ensure_ascii=False) + "'" for x in sec)
                    + '\n] } }\nfilter { mutate { remove_field => ["[event][original]", "[event][sequence]"] } }' + cfg[a:o] + son + cfg[o:]))
        beklenen.update({olay[x]["data_stream"]["dataset"]: x in kaynaklar for x in sec})
    if oto: beklenen = {"wallix.bastion": True, "syslog.unmatched": True, "iis.access": True, "system.security": True, "signapdeneme.yeni": True, "panw_cortex_xdr.alerts_ham": True, "panw_cortex_xdr.alerts": None, "elastic_agent.filebeat": False}
    if any("'" in l[3:-2] for _, g in dpl for l in g.split("\n") if l.startswith(("  '<", "  '{"))): sys.exit("HATA: örnek satırda tek tırnak")
    mpl = signap_pipelines(hosts, AZ)
    if hiz: tmp = [{"pipeline.id": a, "config.string": 'output {\n    pipeline { send_to => ["signap_seq"] }\n}'} for a in ("panw", "agent")] + mpl; serit_ekle(tmp); mpl = tmp[2:]; hiz_ayar(mpl)
    betikler("signap-logstash-deneme")
    s = c["spec"]; pod = {"containers": [{"name": "logstash", "env": [{"name": "LS_JAVA_OPTS", "value": "-Xms600m -Xmx600m"}], "resources": {"requests": {"cpu": "200m", "memory": "1536Mi"}, "limits": {"memory": "1536Mi", "cpu": "2"}}}]}
    if not DUGUM or not DISK: sys.exit("HATA: DUGUM ve DISK değişkenlerini verin")
    pod["nodeSelector"] = {"kubernetes.io/hostname": DUGUM}
    d = {"apiVersion": c["apiVersion"], "kind": "Logstash", "metadata": {"name": "signap-deneme", "namespace": NS},
         "spec": {"version": s["version"], "count": 1, "elasticsearchRefs": s["elasticsearchRefs"],
                  "pipelines": [{"pipeline.id": a, "config.string": g, "pipeline.workers": 1, "queue.type": "memory"} for a, g in dpl] + mpl, "podTemplate": {"spec": pod}}}
    d["spec"]["volumeClaimTemplates"] = [{"metadata": {"name": "logstash-data"}, "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": DISK, "resources": {"requests": {"storage": "6Gi"}}}}]
    pod_ekle(d["spec"], cm="signap-logstash-deneme")
    if k("get", "logstash", "signap-deneme", "-o", "name", izin=True):
        print("Önceki deneme kaldırılıyor..."); k("delete", "logstash", "signap-deneme", "--wait=true", "--timeout=180s"); k("wait", "--for=delete", "pod/signap-deneme-ls-0", "--timeout=180s", izin=True)
    k("apply", "-f", "-", girdi=json.dumps(d))
    print(f"signap-deneme {DUGUM} üzerinde kuruluyor (en çok 6 dakika, 1,5 GB bellek). Canlı Logstash'e dokunulmuyor.")
    son = time.time() + float(os.environ.get("SURE", 360)); p = "signap-deneme-ls-0"
    while time.time() < son:
        st = k("get", "pod", p, "-o", "json", izin=True); cs = (json.loads(st)["status"].get("containerStatuses") or []) if st else []
        if cs and all(x["ready"] for x in cs): break
        if any(x.get("restartCount", 0) > 1 for x in cs): break
        time.sleep(float(os.environ.get("ARA", 5)))
    time.sleep(float(os.environ.get("BEKLE", 30)))
    log = k("logs", p, "-c", "logstash", "--tail=2000", izin=True)
    kotu = [l[:300] for l in log.splitlines() if re.search(r'"level":"(ERROR|FATAL)"|\[(ERROR|FATAL)', l) or "Could not index" in l]
    if kotu or not cs or not all(x["ready"] for x in cs):
        print("SORUN VAR. Bunları gönderin:\n  " + "\n  ".join((kotu or log.splitlines() or ["pod başlamadı: kubectl -n elastic-system describe pod " + p])[-8:])); sys.exit(1)
    os.makedirs(Y, mode=0o700, exist_ok=True); open(os.path.join(Y, "deneme-akislari.txt"), "a").write("".join(f"logs-{d}-{ns}\n" for d in beklenen))
    if hiz:
        print(f'''Pod hazır, günlükte hata yok. 2 dakika sonra Kibana > Dev Tools (yalnızca okur):

GET logs-*-{ns}/_search?size=0&filter_path=aggregations.k.buckets.key,aggregations.k.buckets.doc_count,aggregations.k.buckets.b.buckets
{{ "aggs": {{ "k": {{ "terms": {{ "field": "data_stream.dataset", "size": 50 }}, "aggs": {{ "b": {{ "terms": {{ "field": "integrity.partition" }} }} }} }} }} }}

Beklenen: {", ".join(YOGUN)} -> bölüm 0: 250, bölüm 10: 250;  wallix.bastion, system.application -> yalnızca bölüm 0: 500
10-15 dakika sonra SignaP > Aralık Doğrulama: logs-panw.custom-{ns}, Partition 0 ve 10 -> DOĞRULANDI, 250'şer olay'''); return
    print(f'''Pod hazır, günlükte hata yok. 2 dakika sonra Kibana > Dev Tools (yalnızca okur):

GET logs-*-{ns}/_search?size=0&filter_path=aggregations.k.buckets.key,aggregations.k.buckets.doc_count,aggregations.k.buckets.m.doc_count
{{ "aggs": {{ "k": {{ "terms": {{ "field": "data_stream.dataset", "size": 50 }}, "aggs": {{ "m": {{ "filter": {{ "exists": {{ "field": "integrity.seq" }} }} }} }} }} }} }}

Beklenen: her kaynakta doc_count 500{" (XDR'ın aslı hariç)" if oto else ""}, m.doc_count:''')
    for d, m in beklenen.items(): print(f"   {d:<44} {'500 (mühürlü)' if m else '0   (doc_count 1: tekrarları ES atar; ham kopyası mühürlü)' if m is None else '0   (seçilmedi, eskisi gibi yazıldı)'}")
    print(f"10-15 dakika sonra SignaP > Aralık Doğrulama, Partition 0: logs-<kaynak>-{ns} -> DOĞRULANDI, 500 olay")


def kaynak_kontrol(istenen):
    if not istenen: sys.exit(__doc__)
    out = [y for x in istenen for y in GRUP.get(x, (x,))]; out = list(dict.fromkeys(out)); kotu = [x for x in out if x not in GRUP["hepsi"]]
    if kotu: sys.exit(f"HATA: desteklenmeyen kaynak: {' '.join(kotu)}\n  olanlar: {' '.join(GRUP['hepsi'])}")
    return out


def plan(kaynaklar):
    oto = kaynaklar == ["otomatik"]; kaynaklar = kaynak_kontrol(["hepsi"] if oto else kaynaklar); hazir_mi(); once = canli(); yeni = copy.deepcopy(once); s = yeni["spec"]
    if any(str(p.get("pipeline.id", "")).startswith("signap-") for p in s["pipelines"]):
        sys.exit("HATA: SignaP zaten bağlı. Kaynak listesini değiştirmek için önce geri-al, sonra yeni plan.")
    hosts = re.search(r"hosts => (\[.*?\])", next(p for p in s["pipelines"] if p.get("pipeline.id") == "panw")["config.string"])[1]
    print("== Kaynaklar: " + ", ".join(kaynaklar))
    vars_ = s.get("config", {}).get("queue.max_bytes", "1gb")
    mevcut = sum(bayt(x.get("queue.max_bytes") or vars_) + (bayt(x["dead_letter_queue.max_bytes"]) if x.get("dead_letter_queue.max_bytes") else 0) for x in s["pipelines"]) / 2**20
    disk = [int(k("exec", f"{AD}-ls-{n}", "-c", "logstash", "--", "df", "-B1", "--output=size", "/usr/share/logstash/data").split()[-1]) / 2**20 for n in range(s["count"])]
    bos = min(disk) * 0.98 - mevcut - 512; mb = AZ
    if any(x not in KUCUK for x in kaynaklar):
        mb = {"signap-seq": 1024, "signap-es": 8192, "signap-seal": int(min(30720, bos - 9216))}
        if mb["signap-seal"] < 20480:
            sys.exit("HATA: yoğun kaynaklar için Logstash diski yetersiz: " + ", ".join(f"pod {n} {d / 1024:.0f} GB" for n, d in enumerate(disk)) + ". İki pod da en az 80 GB olmalı (öneri 100 GB).")
    elif sum(mb.values()) > bos: sys.exit("HATA: kuyruklar Logstash diskine sığmıyor")
    print("== Disk: " + ", ".join(f"pod {n} {d / 1024:.0f} GB" for n, d in enumerate(disk)) + f"; mevcut kuyruklar en çok {mevcut / 1024:.0f} GB, eklenen {sum(mb.values()) / 1024:.1f} GB (mühür kuyruğu {mb['signap-seal'] / 1024:.0f} GB)")
    degistir(s["pipelines"], kaynaklar)
    if oto: alan_sart(); otomatik_degistir(s["pipelines"]); print("== OTOMATİK: listede olmayan yeni türler de mühürlenir")
    s["pipelines"] += signap_pipelines(hosts, mb); pod_ekle(s, BELLEK)
    os.makedirs(Y, mode=0o700, exist_ok=True)
    for f, d in ((ONCE, once), (YENI, yeni)):
        with open(f, "w", encoding="utf-8") as h: json.dump(d, h, ensure_ascii=False, indent=1)
    def satir(d):
        d = copy.deepcopy(d); out = []
        for q in d["spec"]["pipelines"]: out += [f"--- pipeline {q['pipeline.id']}"] + [f"{a}: {b}" for a, b in sorted(q.items()) if a != "config.string"] + q["config.string"].split("\n")
        d["spec"]["pipelines"] = "(yukarıda)"; return out + json.dumps(d["spec"], indent=1, ensure_ascii=False, sort_keys=True).split("\n")
    print("== Sunucu belleği (podlar yeniden başlarken en az 1 GB pay olmalı)")
    for l in subprocess.run(["kubectl", "top", "nodes", "--no-headers"], capture_output=True, text=True).stdout.splitlines():
        a = l.split()
        if len(a) >= 5 and a[4].rstrip("%").isdigit(): print(f"   {a[0]:<14} {a[4]}" + ("   <-- DİKKAT: uygulamadan önce yer açılmalı" if int(a[4].rstrip("%")) >= 90 else ""))
    print("== Değişiklikler (+ eklenen, - kaldırılan)")
    print("\n".join(l for l in difflib.unified_diff(satir(once), satir(yeni), lineterm="", n=1) if not l.startswith(("+++", "---  ", "@@"))))
    k("apply", "--dry-run=server", "-f", YENI); print(f"== API sunucusu ayarı kabul ediyor. Canlıda HİÇBİR ŞEY değişmedi.\n   Yedek: {ONCE}\n   Uygulamak için (kararlaştırılan saatte): python3 eck_signap.py uygula")


def fark_yaz(once, yeni, ayar=False):
    def satir(d):
        out = []
        for q in d["spec"]["pipelines"]: out += [f"--- pipeline {q['pipeline.id']}"] + ([f"{q['pipeline.id']}: {a} = {b}" for a, b in sorted(q.items()) if a not in ("config.string", "pipeline.id")] if ayar else []) + q["config.string"].split("\n")
        d = copy.deepcopy(d); d["spec"]["pipelines"] = "(yukarıda)"; return out + json.dumps(d["spec"], indent=1, ensure_ascii=False, sort_keys=True).split("\n")
    print("== Değişiklikler (+ eklenen, - kaldırılan)")
    print("\n".join(l for l in difflib.unified_diff(satir(once), satir(yeni), lineterm="", n=1) if not l.startswith(("+++", "---  ", "@@"))))


def hiz_ayar(pl):
    """Sıra numarası ve mühür sırası değişmez: signap-seq ve signap-seal tek işçili kalır."""
    for ad, d in (("signap-seq", {"pipeline.batch.size": 2000}), ("signap-es", {"pipeline.workers": 4, "pipeline.batch.size": 1000, "pipeline.batch.delay": 200}),
                  ("signap-seal", {"pipeline.batch.size": 1000, "pipeline.batch.delay": 200})):
        for p in pl:
            if p.get("pipeline.id") in (ad, ad + "2"): p.update(d)


def serit_ekle(pl):
    """İkinci şerit: kendi seq/es/seal kuyrukları, kendi bölüm numarası. es ve seal kuyruk sınırı ikiye bölünür, toplam disk 1 GB artar."""
    if any(p.get("pipeline.id") == "signap-seq2" for p in pl): sys.exit("HATA: ikinci şerit zaten açık")
    bul = lambda ad: next((p for p in pl if p.get("pipeline.id") == ad), None) or sys.exit(f"HATA: {ad} pipeline'ı yok")
    seq, es, seal = bul("signap-seq"), bul("signap-es"), bul("signap-seal")
    if seq.get("pipeline.workers") != 1 or not seq.get("pipeline.ordered") or seal.get("pipeline.workers") != 1: sys.exit("HATA: signap-seq ve signap-seal tek işçili ve sıralı olmalı")
    for p in (es, seal): p["queue.max_bytes"] = f"{bayt(p['queue.max_bytes']) // 2**21}mb"
    sinir = bayt(seal["queue.max_bytes"])
    desen = r'path => "/usr/share/logstash/signap/seq\.rb" script_params => \{ "queue_max_bytes" => \d+ \}'
    if len(re.findall(desen, seq["config.string"])) != 1: sys.exit("HATA: signap-seq ayarı beklenen biçimde değil")
    iki = copy.deepcopy([seq, es, seal])
    seq["config.string"] = re.sub(desen, lambda _: f'path => "/usr/share/logstash/signap/seq.rb" script_params => {{ "queue_max_bytes" => {sinir} }}', seq["config.string"])
    for p in iki:
        p["pipeline.id"] += "2"; c = p["config.string"]
        for a in ("signap_seq", "signap_es", "signap_seal"): c = c.replace(f'"{a}"', f'"{a}2"')
        p["config.string"] = re.sub(desen, lambda _: f'path => "/usr/share/logstash/signap/seq2.rb" script_params => {{ "serit" => 10 "queue_dir" => "/usr/share/logstash/data/queue/signap-seal2" "queue_max_bytes" => {sinir} }}', c)
    pl += iki
    for ad in ("panw", "agent"):
        p = bul(ad); c = bir(p["config.string"], '    pipeline { send_to => ["signap_seq"] }\n', '''    if [@metadata][signap_serit] == 1 { pipeline { send_to => ["signap_seq2"] } }
    else { pipeline { send_to => ["signap_seq"] } }
'''); i = c.rfind("\noutput {")
        p["config.string"] = c[:i] + SERIT_FILTRE + c[i:]


SERIT_FILTRE = '''
filter {   # SignaP: yoğun kaynaklar iki mühür şeridine eşit dağıtılır
  if [integrity][original] and [data_stream][dataset] in [ ''' + ", ".join(f'"{x}"' for x in YOGUN) + ''' ] {
    ruby { init => "@n = java.util.concurrent.atomic.AtomicLong.new(0)" code => "event.set('[@metadata][signap_serit]', @n.incrementAndGet % 2)" }
  }
}'''


def surum(s, ad): s["podTemplate"].setdefault("metadata", {}).setdefault("annotations", {})["signap/surum"] = time.strftime(ad + "-%Y%m%d%H%M%S")


def otomatik_yukleme(n):
    """Logstash bu podda pipeline ayarını yeniden başlamadan yüklüyor mu? (yalnızca o satır okunur)"""
    return "true" in k("exec", f"{AD}-ls-{n}", "-c", "logstash", "--", "sh", "-c", "grep -E '^ *(config[.])?reload[.]automatic' /usr/share/logstash/config/logstash.yml", izin=True)


def hat_ayari(n, ad):
    t = k("exec", f"{AD}-ls-{n}", "-c", "logstash", "--", "curl", "-sk", "-m", "20", f"https://localhost:9600/_node/pipelines/{ad}", izin=True)
    try: return next(iter(json.loads(t)["pipelines"].values()))
    except (ValueError, KeyError, StopIteration): return {}


def hiz_kontrol():
    """Yeni ayar podlarda gerçekten çalışıyor mu?"""
    d = json.load(open(HIZ_YENI))["spec"]; bek = {p["pipeline.id"]: (p["pipeline.workers"], p["pipeline.batch.size"]) for p in d["pipelines"] if str(p.get("pipeline.id", "")).startswith("signap-")}
    son = time.time() + float(os.environ.get("SURE", 300)); eksik = {(n, a) for n in range(d["count"]) for a in bek}
    while eksik and time.time() < son:
        for n, a in sorted(eksik):
            h = hat_ayari(n, a)
            if (h.get("workers"), h.get("batch_size")) == bek[a]: eksik.discard((n, a)); print(f"   pod {n}: {a} yeni ayarla çalışıyor ({bek[a][0]} işçi, batch {bek[a][1]})")
        if eksik: time.sleep(float(os.environ.get("ARA", 5)))
    if eksik: sys.exit("DİKKAT: yeni ayar şu hatlarda henüz görünmüyor: " + ", ".join(f"pod {n} {a}" for n, a in sorted(eksik)) + "\n  Pod silmeyin; bu çıktıyı gönderin. Geri dönüş: python3 eck_signap.py geri-al-hiz")
    print("YENİ AYAR BÜTÜN PODLARDA ÇALIŞIYOR.")


def plan_hiz(asama):
    if asama not in ("1", "2"): sys.exit(__doc__)
    hazir_mi(); once = canli(); yeni = copy.deepcopy(once); s = yeni["spec"]
    if not any(p.get("pipeline.id") == "signap-seq" for p in s["pipelines"]): sys.exit("HATA: SignaP bağlı değil")
    if asama == "2":
        serit_ekle(s["pipelines"]); vars_ = s.get("config", {}).get("queue.max_bytes", "1gb")
        for n in range(s["count"]):
            c = lambda *a: k("exec", f"{AD}-ls-{n}", "-c", "logstash", "--", *a)
            for ad in ("signap-es", "signap-seal"):
                dolu = int(c("du", "-sm", f"/usr/share/logstash/data/queue/{ad}").split()[0]); sinir = bayt(next(p for p in s["pipelines"] if p["pipeline.id"] == ad)["queue.max_bytes"]) / 2**20
                print(f"== pod {n}: {ad} kuyruğu {dolu} MB, yeni sınır {sinir:.0f} MB")
                if dolu > sinir * 0.5: sys.exit("HATA: bu kuyruk yeni sınıra göre fazla dolu, önce boşalmalı")
            disk = int(c("df", "-B1", "--output=size", "/usr/share/logstash/data").split()[-1]) / 2**20
            top = sum(bayt(x.get("queue.max_bytes") or vars_) + (bayt(x["dead_letter_queue.max_bytes"]) if x.get("dead_letter_queue.max_bytes") else 0) for x in s["pipelines"]) / 2**20
            print(f"== pod {n}: disk {disk / 1024:.0f} GB, bütün kuyruklar en çok {top / 1024:.0f} GB")
            if top > disk * 0.98: sys.exit("HATA: kuyruklar diske sığmıyor")
    hiz_ayar(s["pipelines"]); canli_yukle = asama == "1" and all(otomatik_yukleme(n) for n in range(s["count"]))
    if not canli_yukle: surum(s, "hiz" + asama)
    print("== Uygulama biçimi: " + ("podlar YENİDEN BAŞLAMAZ, Logstash yalnızca signap-seq, signap-es, signap-seal hatlarını yeniden yükler" if canli_yukle else "podlar SIRAYLA yeniden başlar"))
    os.makedirs(Y, mode=0o700, exist_ok=True)
    for f, d in ((HIZ_ONCE, once), (HIZ_YENI, yeni)):
        with open(f, "w", encoding="utf-8") as h: json.dump(d, h, ensure_ascii=False, indent=1)
    fark_yaz(once, yeni, True); k("apply", "--dry-run=server", "-f", HIZ_YENI)
    print(f"== API sunucusu ayarı kabul ediyor. Canlıda HİÇBİR ŞEY değişmedi.\n   Yedek: {HIZ_ONCE}\n   Uygulamak için: python3 eck_signap.py uygula-hiz")


def uygula_hiz():
    if not os.path.exists(HIZ_YENI): sys.exit("HATA: önce plan-hiz çalıştırın")
    a, b = (json.load(open(f))["spec"]["podTemplate"] for f in (HIZ_ONCE, HIZ_YENI))
    uygula_betikli(HIZ_ONCE, HIZ_YENI, "plan-hiz", "Hızlandırma", ("seq2.rb",), **({"etki": "podlar yeniden başlamayacak, yalnızca signap hatları yeniden yüklenecek"} if a == b else {})); hiz_kontrol()


def geri_al_hiz():
    c = canli(); s = c["spec"]
    if any(p.get("pipeline.id") == "signap-seq2" for p in s["pipelines"]):
        for p in s["pipelines"]:
            if p.get("pipeline.id") in ("panw", "agent"): p["config.string"] = bir(p["config.string"], SERIT_FILTRE, "")
        surum(s, "tekserit"); f = os.path.join(Y, "tek-serit.json")
        with open(f, "w", encoding="utf-8") as h: json.dump(c, h, ensure_ascii=False, indent=1)
        uygula(f, "Tek şeride dönüş (ikinci şerit kuyruğunu boşaltır)")
    else: uygula(HIZ_ONCE, "Hız ayarını geri alma")


def plan_otomatik():
    hazir_mi(); once = canli(); yeni = copy.deepcopy(once); s = yeni["spec"]
    if not any(str(p.get("pipeline.id", "")).startswith("signap-") for p in s["pipelines"]): sys.exit("HATA: önce SignaP bağlanmalı (plan, uygula)")
    alan_sart()
    otomatik_degistir(s["pipelines"])
    s["podTemplate"].setdefault("metadata", {}).setdefault("annotations", {})["signap/surum"] = time.strftime("otomatik-%Y%m%d%H%M%S")   # podlar yeni betikle baştan başlasın
    os.makedirs(Y, mode=0o700, exist_ok=True)
    for f, d in ((OTO_ONCE, once), (OTO_YENI, yeni)):
        with open(f, "w", encoding="utf-8") as h: json.dump(d, h, ensure_ascii=False, indent=1)
    fark_yaz(once, yeni); k("apply", "--dry-run=server", "-f", OTO_YENI)
    print(f"== API sunucusu ayarı kabul ediyor. Canlıda HİÇBİR ŞEY değişmedi.\n   Yedek: {OTO_ONCE}\n   Uygulamak için (kararlaştırılan saatte): python3 eck_signap.py uygula-otomatik")


def uygula_betikli(once, yeni, plan_adi, ne, dosyalar, **ek):
    """Önce betik podlara ulaşır, sonra ayar değişir: arada mühürsüz kayıt kalmaz."""
    if not os.path.exists(yeni): sys.exit(f"HATA: önce {plan_adi} çalıştırın")
    c = canli()["spec"]
    if c != json.load(open(once))["spec"]: sys.exit(f"HATA: canlı ayar plandan sonra değişmiş. Yeniden {plan_adi} çalıştırın.")
    betikler("signap-logstash"); print("Betik podlara ulaşıyor (en çok 3 dakika; canlı ayar henüz değişmedi)...")
    oku = lambda f: betik_oku(f).strip()
    for n in range(c["count"]):
        for f in dosyalar:
            son = time.time() + float(os.environ.get("SURE", 180))
            while k("exec", f"{AD}-ls-{n}", "-c", "logstash", "--", "cat", f"/usr/share/logstash/signap/{f}", izin=True).strip() != oku(f):
                if time.time() > son: sys.exit(f"HATA: {f} pod {n}'e ulaşmadı. Canlı ayar DEĞİŞMEDİ.")
                time.sleep(float(os.environ.get("ARA", 5)))
        print(f"   pod {n}: betik hazır")
    uygula(yeni, ne, **ek)


def bekle():
    son = time.time() + float(os.environ.get("SURE", 900)); ara = float(os.environ.get("ARA", 10)); time.sleep(ara)
    while time.time() < son:
        d = json.loads(k("get", "logstash", AD, "-o", "json")); st = d.get("status", {})
        pods = json.loads(k("get", "pods", "-l", f"logstash.k8s.elastic.co/name={AD}", "-o", "json"))["items"]
        sts = json.loads(k("get", "statefulset", f"{AD}-ls", "-o", "json"))["status"]
        hazir = sum(all(c["ready"] for c in p["status"].get("containerStatuses") or [{"ready": False}]) for p in pods)
        print(f"   {time.strftime('%H:%M:%S')} hazır pod {hazir}/{d['spec']['count']}, güncellenen {sts.get('updatedReplicas', 0)}")
        if st.get("observedGeneration") == d["metadata"]["generation"] and hazir == d["spec"]["count"] and sts.get("currentRevision") == sts.get("updateRevision"): return True
        if any(c.get("restartCount", 0) > 2 for p in pods for c in p["status"].get("containerStatuses") or []): return False
        time.sleep(ara)
    return False


def uygula(dosya, ne, etki="Logstash podları SIRAYLA yeniden başlayacak"):
    if not os.path.exists(dosya): sys.exit("HATA: önce plan çalıştırın")
    if dosya == YENI and canli()["spec"] != json.load(open(ONCE))["spec"]: sys.exit("HATA: canlı ayar plandan sonra değişmiş. Yeniden plan çalıştırın.")
    if input(f"{ne}: {etki}. Devam? (evet/hayır) ").strip() != "evet": sys.exit("Durduruldu.")
    if dosya == YENI: betikler("signap-logstash")
    k("apply", "-f", dosya)
    if not bekle():
        print("SORUN VAR: podlar hazır olmadı.\n  Günlük: kubectl -n elastic-system logs logstash-ls-1 -c logstash --tail=50" + ("\n  Geri dönüş: python3 eck_signap.py geri-al" if dosya == YENI else "\n  Geri dönüş: python3 eck_signap.py geri-al-otomatik" if dosya == OTO_YENI else "\n  Geri dönüş: python3 eck_signap.py geri-al-hiz" if dosya == HIZ_YENI else "")); sys.exit(1)
    for n in range(json.load(open(dosya))["spec"]["count"]):
        kotu = [l[:300] for l in k("logs", f"{AD}-ls-{n}", "-c", "logstash", "--tail=3000", izin=True).splitlines() if re.search(r'"level":"(ERROR|FATAL)"|\[(ERROR|FATAL)', l)]
        print(f"   pod {n}: " + ("günlükte hata yok" if not kotu else "HATA satırları:\n      " + "\n      ".join(kotu[-4:])))
    print("TAMAM.")


def akis_listesi():
    f = os.path.join(Y, "deneme-akislari.txt")
    if os.path.exists(f): print("Deneme logları (kurum onayıyla, Kibana > Dev Tools; tam adlarıyla):\n" + "".join("  DELETE _data_stream/" + l for l in open(f)))


def es_alanlari(yaz):
    """Elasticsearch pod'unun içinden, elastic kullanıcısıyla; parola komut satırına yazılmaz"""
    sys.path.insert(0, os.path.dirname(HERE)); import es_alan
    ref = (canli()["spec"].get("elasticsearchRefs") or [{}])[0].get("name") or sys.exit("HATA: Logstash kaynağında elasticsearchRefs yok")
    sifre = k("get", "secret", f"{ref}-es-elastic-user", "-o", "go-template={{.data.elastic | base64decode}}").strip()
    podlar = json.loads(k("get", "pods", "-l", f"elasticsearch.k8s.elastic.co/cluster-name={ref}", "-o", "json"))["items"]
    pod = next((p["metadata"]["name"] for p in podlar if all(c["ready"] for c in p["status"].get("containerStatuses", [{"ready": False}]))), None) or sys.exit("HATA: hazır Elasticsearch pod'u yok")
    t = lambda x: '"' + x.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def iste(metot, yol, govde):
        ayar = f'user = {t("elastic:" + sifre)}\nrequest = {metot}\nurl = {t("https://localhost:9200" + yol)}\nheader = "Content-Type: application/json"\nwrite-out = "\\n%{{http_code}}"\n'
        if govde is not None: ayar += f"data-binary = {t(json.dumps(govde))}\n"
        c = k("exec", "-i", pod, "-c", "elasticsearch", "--", "curl", "-sk", "-g", "-m", "60", "-K", "-", girdi=ayar)
        b, _, kod = c.rpartition("\n")
        return int(kod), json.loads(b or "{}")
    try: sorun = es_alan.uygula(iste, yaz)
    except RuntimeError as x: sys.exit(f"HATA: {x}")
    for x in sorun: print("  [UYARI] " + x)
    print("SONUÇ: " + ("uyarıları giderin" if sorun else "integrity alanları hazır")); return sorun


def alan_sart():
    if any("şablonunda" in x for x in es_alanlari(False)): sys.exit("HATA: önce python3 eck_signap.py es-hazirla")


def main():
    a = sys.argv[1:] or [""]
    if a[0] and not re.fullmatch(r"[\w.-]+:\d+", SIGNAP): sys.exit("HATA: export SIGNAP=<adres>:9500")
    if a[0] == "hazirlik": hazirlik()
    elif a[0] == "deneme": deneme(a[1:])
    elif a[0] == "deneme-sil": print(k("delete", "logstash", "signap-deneme", "--ignore-not-found").strip() or "zaten yok"); print("Diski de kaldırmak için: kubectl -n elastic-system delete pvc logstash-data-signap-deneme-ls-0"); akis_listesi()
    elif a[0] == "plan": plan(a[1:])
    elif a[0] == "uygula": uygula(YENI, "SignaP bağlantısı")
    elif a[0] == "geri-al": uygula(ONCE, "Geri dönüş (MÜHÜRLEME TAMAMEN KAPANIR)")
    elif a[0] == "deneme-otomatik": deneme([], oto=True)
    elif a[0] == "plan-otomatik": plan_otomatik()
    elif a[0] == "uygula-otomatik": uygula_betikli(OTO_ONCE, OTO_YENI, "plan-otomatik", "Otomatik mühür", ("muhur.rb", "kopya_turleri.txt"))
    elif a[0] in ("es-hazirla", "es-kontrol"): es_alanlari(a[0] == "es-hazirla")
    elif a[0] == "plan-hiz": plan_hiz((a + [""])[1])
    elif a[0] == "deneme-hiz": deneme([], hiz=True)
    elif a[0] == "uygula-hiz": uygula_hiz()
    elif a[0] == "geri-al-hiz": geri_al_hiz()
    elif a[0] == "geri-al-otomatik": uygula(OTO_ONCE, "Kaynak listeli hale dönüş")
    else: sys.exit(__doc__)


if __name__ == "__main__": main()
