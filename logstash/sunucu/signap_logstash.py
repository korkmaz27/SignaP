"""kur.sh'nin yaptığı iş. Python 3.6+; ek paket gerekmez."""
import base64
import difflib
import getpass
import glob
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import es_alan                                                    # noqa: E402
import hat_ekle                                                   # noqa: E402
from lscl import AyarHatasi                                       # noqa: E402

LS = os.environ.get("LSETC", "/etc/logstash")
LSBIN = os.environ.get("LSBIN", "/usr/share/logstash/bin/logstash")
API = os.environ.get("LSAPI", "http://localhost:9600")
YEDEK = os.environ.get("YEDEK", "/var/backups/signap-logstash")
SEQ = os.environ.get("SEQ", "/var/lib/logstash/signap-seq")
BEKLE = float(os.environ.get("BEKLE", 300))
AYAR = os.path.join(HERE, "ayar.json")
B, E = "# >>> SIGNAP-HAT (kur.sh ekledi; elle değiştirmeyin)", "# <<< SIGNAP-HAT"
BETIK = ("muhur.rb", "kopya_turleri.txt", "seq.rb")


def dur(s):
    sys.exit("HATA: " + s)


def oku(y):
    with open(y, encoding="utf-8", newline="") as f:
        return f.read()


def yaz(y, s, ornek=None):
    """Aynı yetki ve sahiple, yarım dosya bırakmadan yazar"""
    y = os.path.realpath(y)
    ornek = ornek or y
    g = y + ".signap-yeni"
    with open(g, "w", encoding="utf-8", newline="") as f:
        f.write(s)
    if os.path.exists(ornek):
        st = os.stat(ornek)
        os.chmod(g, st.st_mode & 0o7777)
        os.chown(g, st.st_uid, st.st_gid)
    os.replace(g, y)


def betik(ad):
    for d in (HERE, os.path.dirname(HERE)):
        if os.path.exists(os.path.join(d, ad)):
            return os.path.join(d, ad)
    dur("pakette %s yok" % ad)


# ---------------------------------------------------------------- pipelines.yml
def yml_temizle(s):
    return re.sub(re.escape(B) + r".*?" + re.escape(E) + r"\n?", "", s, flags=re.S)


def hatlar():
    """-> [(id, [dosyalar])]; Logstash'in okuduğu sırayla"""
    ly = oku(LS + "/logstash.yml") if os.path.exists(LS + "/logstash.yml") else ""
    if re.search(r"^\s*(path\.config|config\.string)\s*:", ly, re.M):
        dur("logstash.yml içinde path.config/config.string var; Logstash bu durumda pipelines.yml'i okumaz. Önce pipelines.yml'e taşıyın.")
    if re.search(r"^\s*xpack\.management\.enabled\s*:\s*[\"']?true", ly, re.M):
        dur("Hatlar Kibana'dan yönetiliyor (xpack.management.enabled). Bu araç yalnızca dosyadaki hatları değiştirir.")
    s = yml_temizle(oku(LS + "/pipelines.yml"))
    liste = []
    for parca in re.split(r"(?m)^\s*-\s+", re.sub(r"(?m)^\s*#.*$", "", s))[1:]:
        a = {}
        for l in parca.splitlines():
            e = re.match(r"\s*([\w.]+)\s*:\s*(.*?)\s*$", l)
            if e:
                v = e.group(2)
                t = re.match(r"\"([^\"]*)\"|'([^']*)'|([^#]*?)(?:\s+#.*)?$", v)
                a[e.group(1)] = next((x for x in t.groups() if x is not None), "") if t else v
        pid = a.get("pipeline.id")
        if not pid:
            dur("pipelines.yml anlaşılamadı (pipeline.id bulunamadı); hiçbir şey değiştirilmedi")
        if pid.startswith("signap-"):
            dur("pipelines.yml içinde SignaP bloğu dışında '%s' var" % pid)
        if not a.get("path.config"):
            dur("'%s' hattının ayarı path.config ile dosyada değil; bu araç değiştiremez" % pid)
        if "/signap-live/" in a["path.config"]:                    # port-modu ile kurulmuş SignaP hattı: zaten mühürlü
            continue
        if "${" in a["path.config"]:
            a["path.config"] = os.path.expandvars(a["path.config"])
        y = a["path.config"]
        y = os.path.join(y, "*") if os.path.isdir(y) else y
        d = sorted(x for x in glob.glob(y) if os.path.isfile(x) and not x.endswith("~"))
        if not d:
            print("  [UYARI] '%s' hattında dosya yok (%s)" % (pid, a["path.config"]))
            continue
        liste.append((pid, d))
    return liste


def ayar():
    if not os.path.exists(AYAR):
        dur("önce ./kur.sh ayarla")
    return json.load(open(AYAR, encoding="utf-8"))


def ayarla():
    e = json.load(open(AYAR, encoding="utf-8")) if os.path.exists(AYAR) else {}

    def sor(ad, soru, var, desen):
        while True:
            v = input("%s [%s]: " % (soru, e.get(ad, var))).strip() or str(e.get(ad, var))
            if re.match("^(?:%s)$" % desen, v):
                return v
            print("  geçersiz değer")
    a = {"signap": sor("signap", "SignaP sunucusunun adresi", "", r"[\w.-]+"),
         "portlar": sor("portlar", "SignaP mühürleme portları (virgülle)", "9500", r"\d+(,\d+)*"),
         "sunucu_no": int(sor("sunucu_no", "Bu Logstash sunucusunun numarası: ilk sunucu 0, ikinci 1 ... HER SUNUCUDA FARKLI", "0", r"\d{1,3}")),
         "serit": int(sor("serit", "Mühür şeridi sayısı (yoğun sunucuda 2-4)", "2", r"[1-9]")),
         "kuyruk": sor("kuyruk", "Kuyruk klasörü (hızlı disk)", "/var/lib/logstash/signap-queue", r"/[\w./-]+"),
         "seal_gb": int(sor("seal_gb", "Şerit başına mühür kuyruğu, GB (SignaP kapalıyken bekleyecek log)", "8", r"\d+")),
         "es_gb": int(sor("es_gb", "Şerit başına Elasticsearch kuyruğu, GB", "8", r"\d+")),
         "es_url": sor("es_url", "Elasticsearch adresi (yalnızca es-hazirla için)", "https://localhost:9200", r"https?://[^\s/]+"),
         "es_ca": sor("es_ca", "Elasticsearch CA sertifikası (sistemde tanımlıysa -)", "-", r"-|/\S+")}
    with open(AYAR, "w", encoding="utf-8") as f:
        json.dump(a, f, indent=1, ensure_ascii=False)
    print("Kaydedildi: ayar.json")


def urls(a):
    return ["https://%s:%s/api/ingest/logstash" % (a["signap"], p) for p in a["portlar"].split(",")]


def hazirla(a):
    """-> (hatlar, {yol: eski}, {yol: yeni}, hedefler, {dosya: metin}, pipelines.yml yeni)"""
    h = hatlar()
    eski = {}
    for _, d in h:
        for y in d:
            try:
                eski[y] = oku(y)
            except UnicodeDecodeError:
                dur("%s UTF-8 değil" % y)
    try:
        yeni, hedef = hat_ekle.ekle(eski, h, a["serit"])
    except AyarHatasi as x:
        dur("%s\n  Hiçbir dosya değiştirilmedi." % x)
    if not hedef:
        dur("Elasticsearch'e yazan bir hat bulunamadı. Yeni kurulumda önce ornek-hatlar/ klasöründeki hatları kurun.")
    gb = {"seq": 1, "es": a["es_gb"], "seal": a["seal_gb"]}
    d, yml = hat_ekle.signap_hatlari(hedef, a["serit"], a["sunucu_no"] * 10, urls(a), a["kuyruk"], gb)
    py = yml_temizle(oku(LS + "/pipelines.yml"))
    py += ("" if py.endswith("\n") else "\n") + B + "\n" + yml + E + "\n"
    return h, eski, yeni, hedef, d, py


def ozet(hedef):
    for h in hedef:
        t = h["tur"]
        print("  %s:%d  ->  %s" % (h["yol"], h["satir"], "aynı akışta doğrudan mühürlenir" if t[0] == "dogrudan" else
                                   "çıktıya dokunulmaz; ham kopyası logs-<%s>_ham-default akışında mühürlenir (%s)" % (re.sub(r"[^a-z0-9_.%{}\[\]@]+", "_", t[1].lower()).strip("_."), h["neden"])))
    if any(h["tur"][0] == "kopya" for h in hedef):
        print("  [UYARI] Ham kopya Elasticsearch'te ek disk kullanır ve Logstash kullanıcısının logs-*_ham-* akışlarına yazma (create_doc, auto_configure) yetkisi olmalıdır")


def gizle(s):
    """Ekrana basılan farkta parola görünmesin"""
    return re.sub(r"""((?:password|api_key|cloud_auth|passphrase|secret|token)\w*["']?\s*=>\s*)("(?:\\"|[^"])*"|'(?:\\'|[^'])*'|[^\s"'{}]+)""", r"\1***", s, flags=re.I)


def plan():
    _, eski, yeni, hedef, d, py = hazirla(ayar())
    print("== Mühürlenecek Elasticsearch çıktıları")
    ozet(hedef)
    print("== Farklar (+ eklenen, - kaldırılan)")
    for y in sorted(eski):
        f = list(difflib.unified_diff(eski[y].splitlines(), yeni[y].splitlines(), y, y, lineterm="", n=0))
        if f:
            print("\n".join(gizle(x) for x in f))
    print("== Yeni SignaP hatları: " + ", ".join(sorted(x[:-5] for x in d)))
    print("== Hiçbir şey değiştirilmedi. Uygulamak için: ./kur.sh kur")


# ---------------------------------------------------------------- bağlantı
def iste(url, metot="GET", govde=None, baslik=None, ca=None, sure=15):
    c = ssl.create_default_context(cafile=ca) if url.startswith("https") else None
    q = urllib.request.Request(url, method=metot, data=None if govde is None else json.dumps(govde).encode(), headers=dict({"Content-Type": "application/json"}, **(baslik or {})))
    o = urllib.request.build_opener(urllib.request.ProxyHandler({}), *([urllib.request.HTTPSHandler(context=c)] if c else []))
    try:
        with o.open(q, timeout=sure) as r:
            b = r.read()
            kod = r.status
    except urllib.error.HTTPError as x:
        b, kod = x.read(), x.code
    except (OSError, ssl.SSLError) as x:
        return 0, {"error": {"reason": str(x)}}
    try:
        return kod, json.loads(b.decode() or "{}")
    except ValueError:
        return kod, {}


def es_hazirla():
    a = ayar()
    ca = None if a["es_ca"] == "-" else a["es_ca"]
    k = os.environ.get("ES_KULLANICI") or input("Elasticsearch yönetici kullanıcısı [elastic]: ").strip() or "elastic"
    p = os.environ.get("ES_PAROLA") or getpass.getpass("Parolası (kaydedilmez): ")
    b = {"Authorization": "Basic " + base64.b64encode(("%s:%s" % (k, p)).encode()).decode()}
    f = lambda m, y, g: iste(a["es_url"] + y, m, g, b, ca, 60)
    kod, r = f("GET", "/", None)
    if kod != 200:
        dur("Elasticsearch yanıtı: HTTP %s %s" % (kod, r.get("error", "") if kod == 0 else ""))
    try:
        s = es_alan.uygula(f)
    except RuntimeError as x:
        dur(str(x))
    for x in s:
        print("  [UYARI] " + x)
    print("SONUÇ: " + ("uyarıları giderin" if s else "integrity alanları hazır"))


def duz(v):
    """Ayar değeri -> metin; ${DEGISKEN} ortamdan çözülür. Çözülemezse (Logstash keystore) None"""
    v = re.sub(r"^\[\s*|\s*,?\s*\]$", "", v or "").strip()
    e = re.match(r'"((?:\\"|[^"])*)"|\'((?:\\\'|[^\'])*)\'|([^\s,]+)', v)
    if not e:
        return None
    v = next(x for x in e.groups() if x is not None)
    v = re.sub(r"\$\{(\w+)(?::([^}]*))?\}", lambda m: os.environ.get(m.group(1), m.group(2) if m.group(2) is not None else "\0"), v)
    return None if "\0" in v else v


def yetki(hedef, bak):
    """Yetki eksikse Elasticsearch 403 verir, Logstash o kaydı SONSUZA KADAR yeniden dener ve bütün hat durur. Kurmadan önce sorulur."""
    for h in hedef:
        y, t = h["ayar"], h["tur"]
        yer = "%s:%d" % (h["yol"], h["satir"])
        url, kul, par, key = [duz(y.get(x)) for x in ("hosts", "user", "password", "api_key")]
        if not url or not (key or (kul and par)):
            print("  [UYARI] %s: Elasticsearch yetkisi denetlenemedi (adres ya da parola ayardan okunamadı). create_doc ve auto_configure yetkisini elle doğrulayın" % yer)
            continue
        url = (url if "://" in url else "https://" + url).rstrip("/")
        b = {"Authorization": "ApiKey " + base64.b64encode(key.encode()).decode() if key else "Basic " + base64.b64encode(("%s:%s" % (kul, par)).encode()).decode()}
        ca = duz(y.get("ssl_certificate_authorities") or y.get("cacert"))
        if t[0] == "kopya":
            ad = re.sub(r"%\{[^}]*\}", "x", t[1]).lower()
            ist = ["logs-%s_ham-default" % (re.sub(r"[^a-z0-9_.]+", "_", ad).strip("_.") or "diger")]
        else:
            ist = ["logs-signapyetki-default", "logs-signapyetki_ham-default"] + ([".logs-endpoint.diagnostic.collection-default", ".logs-endpoint.action.responses-default"] if h["agent"] else [])
        try:
            kod, r = iste(url + "/_security/user/_has_privileges", "POST", {"index": [{"names": ist, "privileges": ["create_doc", "auto_configure"]}]}, b, ca if ca and os.path.exists(ca) else None)
        except (OSError, ValueError) as x:
            kod, r = 0, {"error": {"reason": str(x)}}
        if kod != 200:
            print("  [UYARI] %s: Elasticsearch yetkisi denetlenemedi (HTTP %s)" % (yer, kod))
            continue
        eksik = sorted(i for i, p in r.get("index", {}).items() if not all(p.values()))
        gizli = [i for i in eksik if i.startswith(".")]
        if gizli:
            print("  [UYARI] %s: '%s' kullanıcısı .logs-endpoint.* akışlarına yazamıyor. Elastic Defend kullanılıyorsa hat DURUR; kullanıcının rolüne ekleyin" % (yer, kul or "api_key"))
        eksik = [i for i in eksik if i not in gizli]
        bak(not eksik, "%s: Elasticsearch yazma yetkisi var" % yer, "%s: '%s' kullanıcısının yazma yetkisi (create_doc, auto_configure) yok: %s. Bu haliyle kurulursa log akışı durur" % (yer, kul or "api_key", ", ".join(eksik)))


def token_al(a):
    t = []
    for p in a["portlar"].split(","):
        t.append(os.environ.get("TOK_" + p) or getpass.getpass("SignaP %s portunun token'ı (arayüz > Token > Kopyala): " % p))
        if re.search(r"[\"\\\s]", t[-1]) or not t[-1]:
            dur("token boş ya da geçersiz karakter içeriyor")
    return t


def kontrol(a, tok=None, hedef=()):
    hata = []

    def bak(ok, iyi, kotu):
        print("  [TAMAM] " + iyi if ok else "  [HATA]  " + kotu)
        if not ok:
            hata.append(kotu)
    crt = os.path.join(HERE, "signap-listener.crt")
    bak(os.path.exists(LSBIN), "Logstash bulundu", "Logstash bulunamadı (%s)" % LSBIN)
    bak(os.path.exists(crt), "SignaP sertifikası var", "signap-listener.crt bu klasörde yok (SignaP'ta: data/sealer/tls/listener.crt)")
    d = a["kuyruk"]
    while not os.path.isdir(d):
        d = os.path.dirname(d)
    bos, ger = shutil.disk_usage(d).free // 2 ** 30, a["serit"] * (1 + a["es_gb"] + a["seal_gb"])
    kurulu = os.path.isdir(LS + "/signap")
    bak(kurulu or bos > ger, "disk: %d GB boş, SignaP kuyrukları en çok %d GB" % (bos, ger), "disk: %d GB boş, SignaP kuyrukları %d GB isteyebilir" % (bos, ger))
    yetki(hedef, bak)
    if not os.path.exists(crt):
        return hata
    benim = {a["sunucu_no"] * 10 + s for s in range(a["serit"])}
    for i, u in enumerate(urls(a)):
        kok = u.split("/api/")[0]
        kod, st = iste(kok + "/", ca=crt)
        bak(kod == 200 and "sealing" in st, kok + " erişiliyor", "%s yanıt: HTTP %s %s" % (kok, kod, st.get("error", {}).get("reason", "") if kod == 0 else ""))
        if tok:
            k2, _ = iste(u, "POST", [], {"Authorization": "Bearer " + tok[i]}, crt)
            bak(k2 == 200, kok + " token kabul edildi", "%s token'ı kabul etmedi (HTTP %s)" % (kok, k2))
        for q in (st.get("sealing") or {}).get("partitions", []):
            if q["partition"] in benim and not os.path.exists(os.path.join(SEQ, "%s_%d" % (q["source"], q["partition"]))):
                bak(False, "", "bölüm %d SignaP'ta kullanılıyor (%s) ama bu sunucunun sayacında yok: başka bir Logstash aynı sunucu numarasını kullanıyor olabilir" % (q["partition"], q["source"]))
                break
    return hata


# ---------------------------------------------------------------- Logstash
def servis(*k):
    return subprocess.call(["systemctl"] + list(k))


def yeniden_baslat():
    try:
        subprocess.call(["systemctl", "stop", "logstash"], timeout=float(os.environ.get("DUR", 180)))
    except subprocess.TimeoutExpired:
        print("   Logstash kapanmadı, zorla durduruluyor (disk kuyrukları korunur)")
        servis("kill", "--kill-who=main", "-s", "SIGKILL", "logstash")
        time.sleep(3)
    servis("start", "logstash")


def calisan():
    kod, r = iste(API + "/_node/stats/pipelines", sure=5)
    return {k: ((v or {}).get("queue") or {}).get("events_count") or 0 for k, v in r.get("pipelines", {}).items() if (v or {}).get("events")} if kod == 200 else None


def bekle(idler, sure):
    """-> çalışmayan hatlar"""
    son = time.time() + sure
    while True:
        c = calisan()
        eksik = sorted(set(idler) - set(c or {}))
        if c is not None and not eksik:
            time.sleep(float(os.environ.get("ARA", 5)))
            c = calisan()                                          # hemen düşen hat olmasın
            eksik = sorted(set(idler) - set(c or {}))
            if c is not None and not eksik:
                return []
        if time.time() > son:
            return eksik or ["(Logstash API yanıt vermiyor)"]
        time.sleep(float(os.environ.get("ARA", 5)))


def sina(a, h, yeni, d, py):
    """Ayarı ayrı bir kopyada Logstash'in kendisine okutur; çalışan servise dokunmaz"""
    t = tempfile.mkdtemp(prefix="signap-")
    try:
        os.chmod(t, 0o755)
        et = t + "/etc"
        shutil.copytree(LS, et, symlinks=False, ignore=shutil.ignore_patterns("signap"))
        os.makedirs(et + "/signap")
        cev = lambda s: s.replace(hat_ekle.DIZIN + "/", et + "/signap/")
        for ad, m in d.items():
            yaz(et + "/signap/" + ad, cev(m))
        for f in BETIK:
            shutil.copy(betik(f), et + "/signap/" + f)
        shutil.copy(os.path.join(HERE, "signap-listener.crt"), et + "/signap/")
        parca = []
        for n, (pid, dosyalar) in enumerate(h):
            os.makedirs(et + "/signap/hat%d" % n)
            for i, y in enumerate(dosyalar):
                yaz("%s/signap/hat%d/%04d.conf" % (et, n, i), cev(yeni[y]))
            parca.append('- pipeline.id: "%s"\n  path.config: "%s/signap/hat%d/*.conf"\n' % (pid, et, n))
        yaz(et + "/pipelines.yml", "".join(parca) + "\n".join(l for l in cev(py[py.index(B):]).splitlines() if not l.startswith("#")) + "\n")
        os.makedirs(t + "/data")
        subprocess.call(["chown", "-R", "logstash:logstash", t])
        k = [LSBIN, "--path.settings", et, "--path.data", t + "/data", "--path.logs", t + "/data", "-t"]
        if os.geteuid() == 0:
            k = ["runuser", "-u", "logstash", "--"] + k
        r = subprocess.run(k, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        c = r.stdout.decode("utf-8", "replace")
        if r.returncode or "Configuration OK" not in c:
            print("\n".join([l[:400] for l in c.splitlines() if re.search("ERROR|FATAL|rror", l)][-8:]))
            return False
        return True
    finally:
        shutil.rmtree(t, ignore_errors=True)


def geri_yukle(y):
    for l in json.load(open(y + "/dosyalar.json", encoding="utf-8")):
        yaz(l["yol"], oku(os.path.join(y, l["ad"])))


def kur():
    a = ayar()
    tok = token_al(a)
    h, eski, yeni, hedef, d, py = hazirla(a)
    print("== Kontrol")
    if kontrol(a, tok, hedef):
        dur("önce [HATA] satırlarını giderin; hiçbir şey değiştirilmedi")
    print("== Mühürlenecek Elasticsearch çıktıları")
    ozet(hedef)
    d = {k: re.sub(r"__TOKEN_(\d+)__", lambda e: tok[int(e.group(1))], v) for k, v in d.items()}
    print("== Ayar, çalışan Logstash'e dokunmadan sınanıyor (1-2 dakika)")
    if not sina(a, h, yeni, d, py):
        dur("Logstash yeni ayarı kabul etmedi; hiçbir şey değiştirilmedi")
    print("   Configuration OK")
    once = calisan()
    if once is None:
        dur("Logstash API'sine ulaşılamıyor (%s); kurulumdan sonra hatları denetleyemem. Gerekirse LSAPI değişkenini verin." % API)
    bozuk = sorted(p for p, _ in h if p not in once)
    if bozuk:
        print("  [UYARI] şu an zaten çalışmayan hat: " + ", ".join(bozuk))
    if input("Logstash YENİDEN BAŞLATILACAK (log akışı kısa süre durur). Devam? (evet/hayır) ").strip() != "evet":
        dur("vazgeçildi; hiçbir şey değiştirilmedi")
    os.makedirs(YEDEK, mode=0o700, exist_ok=True)
    y = tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S-"), dir=YEDEK)
    liste = []
    for i, f in enumerate(sorted(eski) + [LS + "/pipelines.yml"]):
        shutil.copy2(f, "%s/%03d" % (y, i))
        liste.append({"yol": f, "ad": "%03d" % i})
    with open(y + "/dosyalar.json", "w", encoding="utf-8") as f:
        json.dump(liste, f)
    if os.path.isdir(LS + "/signap"):
        shutil.copytree(LS + "/signap", y + "/signap")
    print("== Yedek: " + y)
    sd = LS + "/signap"
    os.makedirs(sd, exist_ok=True)
    for f in glob.glob(sd + "/*.conf"):
        os.remove(f)
    for ad, m in d.items():
        yaz(sd + "/" + ad, m)
    for f in BETIK:
        shutil.copy(betik(f), sd + "/" + f)
    shutil.copy(os.path.join(HERE, "signap-listener.crt"), sd)
    for k in (SEQ, a["kuyruk"]):
        os.makedirs(k, exist_ok=True)
        subprocess.call(["chown", "logstash:logstash", k])
    subprocess.call(["chown", "-R", "root:logstash", sd])
    os.chmod(sd, 0o750)
    for f in glob.glob(sd + "/*"):
        os.chmod(f, 0o640)
    for f in eski:
        if yeni[f] != eski[f]:
            yaz(f, yeni[f])
    yaz(LS + "/pipelines.yml", py)
    print("== Logstash yeniden başlatılıyor")
    yeniden_baslat()
    signap = [x[:-5] for x in d]
    eksik = bekle([p for p, _ in h if p in once] + signap, BEKLE)
    if eksik:
        subprocess.call("journalctl -u logstash --since -10min --no-pager 2>/dev/null | grep -E '\\[(ERROR|FATAL)' | cut -c1-400 | tail -5", shell=True)
        print("HATA: çalışmayan hat: %s. Geri alınıyor." % ", ".join(eksik))
        c = calisan() or {}
        kalan = {k: n for k, n in c.items() if k.startswith("signap-") and n}
        geri_yukle(y)
        if os.path.isdir(y + "/signap"):
            shutil.rmtree(sd)
            shutil.copytree(y + "/signap", sd)
            subprocess.call(["chown", "-R", "root:logstash", sd])
        yeniden_baslat()
        e2 = bekle([p for p in once], BEKLE)
        if kalan:
            print("  [UYARI] SignaP kuyruklarında işlenmemiş kayıt kaldı: %s. %s klasörünü SİLMEYİN; yeniden kurulunca işlenir." % (kalan, a["kuyruk"]))
        dur("kurulum geri alındı" + ("; ama şu hatlar hâlâ çalışmıyor: " + ", ".join(e2) if e2 else ", eski hatlar çalışıyor"))
    print("KURULDU. Mevcut %d hat ve %d SignaP hattı çalışıyor." % (len(h), len(signap)))
    print("15 dakika sonra SignaP > Aralık Doğrulama'da kaynakları doğrulayın. Sonradan hat ya da çıktı eklerseniz: ./kur.sh kontrol")


def durum():
    a = ayar()
    kotu = kontrol(a)
    h = hatlar()
    yeni = {}
    if os.path.isdir(LS + "/signap"):
        eski = {y: oku(y) for _, d in h for y in d}
        try:
            yeni, hedef = hat_ekle.ekle(eski, h, a["serit"])
        except AyarHatasi as x:
            dur(str(x))
        fark = [y for y in eski if eski[y] != yeni[y]]
        if fark:
            kotu.append("x")
            print("  [HATA]  Kurulumdan sonra değişen, mühürlemesi eksik dosya: %s\n          Yeniden ./kur.sh plan ve ./kur.sh kur çalıştırın" % ", ".join(fark))
        else:
            print("  [TAMAM] Elasticsearch'e yazan %d çıktının hepsi mühürleme hattında" % len(hedef))
        c = calisan()
        eksik = sorted(({p for p, _ in h} | {os.path.basename(x)[:-5] for x in glob.glob(LS + "/signap/signap-*.conf")}) - set(c or {}))
        if eksik:
            kotu.append("x")
            print("  [HATA]  Çalışmayan hat: " + ", ".join(eksik))
        for k, n in sorted((c or {}).items()):
            if n:
                print("  kuyruk  %-28s %d" % (k, n))
    else:
        print("  SignaP bu Logstash'te kurulu değil")
    print("SONUÇ: " + ("[HATA] satırlarını giderin" if kotu else "sorun yok"))
    sys.exit(1 if kotu else 0)


def geri_al():
    h = hatlar()
    eski = {y: oku(y) for _, d in h for y in d}
    deg = {y: hat_ekle.temizle(m) for y, m in eski.items() if hat_ekle.temizle(m) != m}
    c = calisan() or {}
    if not deg and B not in oku(LS + "/pipelines.yml"):
        dur("SignaP kurulu görünmüyor")
    if input("Mühürleme KAPATILACAK, Logstash yeniden başlatılacak. Devam? (evet/hayır) ").strip() != "evet":
        dur("vazgeçildi")
    if deg:
        for y, m in deg.items():
            yaz(y, m)
        yeniden_baslat()                                            # SignaP hatları kalır: kuyruktaki loglar işlensin
        eksik = bekle([p for p, _ in h if p in c], BEKLE)
        if eksik:
            dur("çalışmayan hat: " + ", ".join(eksik))
        print("Dosyalar eski haline döndü, yeni loglar artık mühürlenmiyor. Kuyrukta kalanların işlenmesi bekleniyor...")
    son = time.time() + float(os.environ.get("BOSALT", 300))
    while True:
        c = calisan()
        kalan = None if c is None else {k: n for k, n in c.items() if k.startswith("signap-") and n}
        if kalan == {}:
            break
        if time.time() > son:
            dur("SignaP kuyruklarında kayıt var: %s. Hatlar açık bırakıldı; boşalınca ./kur.sh geri-al komutunu tekrar çalıştırın." % (kalan if kalan is not None else "okunamadı"))
        time.sleep(float(os.environ.get("ARA", 5)))
    yaz(LS + "/pipelines.yml", yml_temizle(oku(LS + "/pipelines.yml")))
    yeniden_baslat()
    eksik = bekle([p for p, _ in h if p in c], BEKLE)
    if eksik:
        dur("çalışmayan hat: " + ", ".join(eksik))
    shutil.rmtree(LS + "/signap", ignore_errors=True)
    print("GERİ ALINDI. Sıra sayaçları (%s) ve yedekler (%s) silinmedi." % (SEQ, YEDEK))


KOMUT = {"ayarla": ayarla, "es-hazirla": es_hazirla, "plan": plan, "kur": kur, "kontrol": durum, "geri-al": geri_al}
if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in KOMUT:
        print("".join(l[2:] for l in open(os.path.join(HERE, "kur.sh"), encoding="utf-8").read().splitlines(True)[1:8]))
        sys.exit(2)
    KOMUT[sys.argv[1]]()
