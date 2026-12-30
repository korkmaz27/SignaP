#!/usr/bin/env bash
# Logstash node'unda (root) çalışır. Mevcut Logstash pipeline'larına DOKUNMAZ, SignaP pipeline'larını ekler.
#   ./kur.sh kontrol   hiçbir şeyi değiştirmez, eksikleri listeler
#   ./kur.sh kur       kontrol + yedek + ayrı dizinde sınama + kurulum; portlar açılmazsa kendisi geri alır
#   ./kur.sh geri-al   son yedeğe döner
set -uo pipefail
cd "$(dirname "$0")"; source conf/ayar.env
LSETC=${LSETC:-/etc/logstash}; LSBIN=${LSBIN:-/usr/share/logstash/bin/logstash}; SEQ=${SEQ:-/var/lib/logstash/signap-seq}
SVC="systemctl"; YEDEK=${YEDEK:-/var/backups/signap-logstash}; BEKLE=${BEKLE:-60}
B="# >>> SIGNAP"; E="# <<< SIGNAP"
HATA=0; hata() { echo "  [HATA]  $*"; HATA=1; }; uyari() { echo "  [UYARI] $*"; }; tamam() { echo "  [TAMAM] $*"; }
PORTLAR=$(sed -nE 's/.*(tcp|udp) \{ port => ([0-9]+).*/\1:\2/p' conf/intake-*.conf | sort -u)
SEALURL=$(sed -nE 's/^ *url => "([^"]+)".*/\1/p' conf/seal-*.conf | sort -u)
CAF=conf/signap-es-ca.crt; [ -f "$CAF" ] || CAF=$ES_CA    # pakette CA yoksa node'daki mevcut CA kullanılır
dinliyor() { ss -ln"${1:0:1}" | grep -qE "[:.]$2 "; }
bizim() { grep -qF "$B" "$LSETC/pipelines.yml" 2>/dev/null; }

sirlar() {
  [ -n "${ES_PW:-}" ] || { read -rsp "  Elasticsearch '$ES_USER' parolası${ES_PWVAR:+ (yalnızca bağlantı kontrolü için; ayarda \${$ES_PWVAR} kullanılır)}: " ES_PW; echo; }
  for u in $SEALURL; do p=$(sed -E 's#.*:([0-9]+)/.*#\1#' <<<"$u"); v=TOK_$p
    [ -n "${!v:-}" ] || { read -rsp "  SignaP $p portunun token'ı (arayüz > Token > Kopyala): " x; echo; printf -v "$v" %s "$x"; }; done
}
es() { printf 'user = "%s:%s"\n' "$ES_USER" "$(sed 's/[\\"]/\\&/g' <<<"$ES_PW")" | curl -s -m 10 -K - --cacert "$CAF" "$@"; }

kontrol() {
  echo "== Makine"
  [ "$(id -u)" = 0 ] && tamam "root" || hata "root ile çalıştırın"
  for t in curl python3 ss; do command -v $t >/dev/null || hata "$t komutu yok"; done
  [ -x "$LSBIN" ] && tamam "Logstash $("$LSBIN" --version 2>/dev/null | tail -1)" || hata "Logstash bulunamadı ($LSBIN)"
  [ -f "$LSETC/pipelines.yml" ] && tamam "pipelines.yml bulundu; mevcut içerik korunacak" || hata "$LSETC/pipelines.yml yok"
  grep -qE '^ *(path\.config|config\.string)' "$LSETC/logstash.yml" 2>/dev/null && hata "logstash.yml içinde path.config/config.string var: Logstash bu durumda pipelines.yml'i okumaz"
  echo "  CPU $(nproc) | RAM $(free -g | awk 'NR==2{print $2}') GB | heap $(grep -E '^-Xmx' "$LSETC/jvm.options" 2>/dev/null | tr -d '\n')"
  HP=$(sed -nE 's/^-Xmx([0-9]+)[gG].*/\1/p' "$LSETC/jvm.options" "$LSETC"/jvm.options.d/*.options 2>/dev/null | tail -1)
  [ "${HP:-1}" -ge 6 ] || uyari "Logstash heap ${HP:-1} GB; yüksek EPS için $LSETC/jvm.options içinde -Xms8g ve -Xmx8g önerilir (16 GB RAM)"
  [ -r "$CAF" ] && tamam "ES CA: $CAF" || hata "ES CA sertifikası yok: $CAF"
  GER=$(sed -nE 's/.*queue.max_bytes: ([0-9]+)gb/\1/p' conf/pipelines.yml | awk '{s+=$1} END{print s+0}')
  d=$QDIR; while [ ! -d "$d" ]; do d=$(dirname "$d"); done; BOS=$(df -BG --output=avail "$d" | tail -1 | tr -dc 0-9)
  if [ "$BOS" -gt "$GER" ]; then tamam "disk: $QDIR için $BOS GB boş, kuyruklar en çok $GER GB"; else hata "disk: $QDIR için $BOS GB boş, kuyruklar $GER GB isteyebilir (Logstash başlamaz)"; fi
  timedatectl show -p NTPSynchronized 2>/dev/null | grep -q yes && tamam "saat eşitlemesi" || uyari "NTP eşitlemesi görünmüyor"
  echo "== Log kabul portları"
  for x in $PORTLAR; do if dinliyor ${x%:*} ${x#*:}; then bizim && tamam "$x (SignaP kurulu)" || hata "$x şu an başka bir program/pipeline tarafından kullanılıyor"; else tamam "$x boş"; fi; done
  if ! bizim; then for id in $(sed -nE 's/^- pipeline.id: //p' conf/pipelines.yml); do grep -qE "pipeline.id: *\"?$id\"?\s*$" "$LSETC/pipelines.yml" 2>/dev/null && hata "pipeline adı zaten var: $id"; done; fi
  echo "== Elasticsearch"
  for h in $(cat conf/es-hosts.txt); do c=$(es -o /dev/null -w '%{http_code}' "$h/"); [ "$c" = 200 ] && tamam "$h" || hata "$h yanıt: HTTP $c (000 = ağ/sertifika, 401 = parola)"; done
  h=$(head -1 conf/es-hosts.txt)
  for s in $(sed -nE 's/.*"(stream|\[signap\]\[stream\])" => "([^"]+)".*/\2/p' conf/intake-*.conf | sort -u); do
    r=$(es -X POST "$h/_security/user/_has_privileges" -H 'Content-Type: application/json' -d "{\"index\":[{\"names\":[\"$s\"],\"privileges\":[\"create_doc\",\"auto_configure\"]}]}" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("has_all_requested"))' 2>/dev/null)
    [ "$r" = True ] && tamam "$s yazma yetkisi" || hata "$s için yazma yetkisi yok ya da sorgulanamadı"
  done
  echo "== SignaP"
  for u in $SEALURL; do b=${u%/api/*}; p=${b##*:}; v=TOK_$p
    st=$(curl -s -m 10 --cacert conf/signap-listener.crt "$b/")
    c=$(printf 'header = "Authorization: Bearer %s"\n' "${!v}" | curl -s -m 10 -K - --cacert conf/signap-listener.crt -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '[]' "$u")
    [ "$c" = 200 ] && tamam "$b (TLS + token)" || { hata "$b yanıt: HTTP $c (000 = ağ/sertifika, 401 = token)"; continue; }
    # Sıra durumu silinmiş/yeniden kurulmuş node: numaralar geri giderse ES ve SignaP yeni logları "tekrar" sayıp atar
    MSG=$(python3 - "$SEQ" "$p" "$st" <<'PY'
import glob, json, os, re, sys
seqdir, port, st = sys.argv[1:4]
own = set()
if os.path.exists("conf/PARTS.json"):
    own = {tuple(x) for x in json.load(open("conf/PARTS.json"))}
for f in [] if own else glob.glob("conf/intake-*.conf"):
    s = open(f).read(); stream = re.search(r'"stream" => "([^"]+)"', s).group(1)
    own |= {(stream, int(x)) for x in re.findall(r'" => (\d+)', re.search(r'"devices" => \{(.*?)\}', s).group(1))}
for q in json.loads(st).get("sealing", {}).get("partitions", []):
    k = (q["source"], q["partition"])
    if k not in own: continue
    path = os.path.join(seqdir, f"{k[0]}_{k[1]}")
    cur = int(open(path).read() or 0) if os.path.exists(path) else 0
    if cur <= q["last_seq"]: print(f"{k[0]}:{k[1]} SignaP'ta {q['last_seq']} numarasına kadar mühürlü, bu node'daki sayaç {cur}")
PY
)
    [ -z "$MSG" ] || hata "sıra sayacı geride, yeni loglar reddedilir: $MSG"
  done
  [ $HATA = 0 ] && echo "SONUÇ: kuruluma hazır" || echo "SONUÇ: önce [HATA] satırlarını giderin"
  return $HATA
}

yeniden_baslat() {   # takılı bir pipeline normal kapanmayı sonsuza kadar bekletebilir; disk kuyrukları zorla kapatmada korunur
  if ! timeout "${DUR:-120}" $SVC stop logstash; then
    echo "   Logstash ${DUR:-120} sn içinde kapanmadı, zorla durduruluyor"; $SVC kill --kill-who=main -s SIGKILL logstash; sleep 3; fi
  $SVC start logstash
}

calismayan() {   # $1: pipelines.yml; içinde olup Logstash'te çalışmayan pipeline'lar
  comm -23 <(sed -nE 's/^ *- *pipeline.id: *"?([^" ]+)"? *$/\1/p' "$1" | sort) \
    <(curl -s -m 5 "${LSAPI:-localhost:9600}/_node/pipelines" | python3 -c 'import json,sys; print("\n".join(json.load(sys.stdin).get("pipelines", {})))' 2>/dev/null | sort)
}

geri_al() {
  Y=$(ls -1d "$YEDEK"/* 2>/dev/null | tail -1); [ -n "$Y" ] || { echo "yedek yok"; return 1; }
  cp -a "$Y/pipelines.yml" "$LSETC/pipelines.yml"; rm -rf "$LSETC/signap-live"; [ -d "$Y/signap-live" ] && cp -a "$Y/signap-live" "$LSETC/"
  yeniden_baslat && echo "Geri alındı: $Y (kuyruk ve sıra sayacı dosyaları silinmedi)"
}

kur() {
  sirlar; kontrol || return 1
  read -rp "Logstash YENİDEN BAŞLATILACAK (mevcut log akışı kısa süre durur). Devam? (evet/hayır) " a; [ "$a" = evet ] || return 1
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; chmod 755 "$T"
  cp -a "$LSETC" "$T/etc"; rm -rf "$T/etc/signap-live"; mkdir "$T/etc/signap-live"
  cp conf/intake-*.conf conf/seal-*.conf conf/live-es*.conf conf/seq.rb "$T/etc/signap-live/"
  ES_PW="$ES_PW" TOKS="$(for u in $SEALURL; do p=$(sed -E 's#.*:([0-9]+)/.*#\1#' <<<"$u"); v=TOK_$p; echo "$p ${!v}"; done)" python3 - "$T/etc/signap-live" <<'PY' || return 1
import glob, os, re, sys
toks = dict(l.split(" ", 1) for l in os.environ["TOKS"].splitlines())
pw = os.environ["ES_PW"]
if not any("__LS_PW__" in open(f).read() for f in glob.glob(sys.argv[1] + "/*.conf")): pw = ""   # parola değişkenden geliyor
if '"' in pw or "\\" in pw: sys.exit("HATA: ES parolasında \" ya da \\ var; Logstash ayarına güvenle yazılamaz, başka parola verin")
for f in glob.glob(sys.argv[1] + "/*.conf"):
    s = open(f).read().replace("__LS_PW__", pw)
    m = re.search(r'url => "https?://[^:/"]+:(\d+)/', s)
    if m: s = s.replace("__SIGNAP_TOKEN__", toks[m.group(1)])
    open(f, "w").write(s)
PY
  sed -i "/^$B/,/^$E/d" "$T/etc/pipelines.yml"
  [ -z "$(tail -c1 "$T/etc/pipelines.yml")" ] || echo >> "$T/etc/pipelines.yml"
  { echo "$B (kur.sh ekledi; elle değiştirmeyin)"; grep -v '^#' conf/pipelines.yml; echo; echo "$E"; } >> "$T/etc/pipelines.yml"
  chown -R root:logstash "$T/etc/signap-live"; chmod 750 "$T/etc/signap-live"; chmod 640 "$T"/etc/signap-live/*
  mkdir -p "$LSETC/certs" "$SEQ" "$QDIR"
  install -m 644 conf/signap-listener.crt "$LSETC/certs/signap-listener.crt"; [ ! -f conf/signap-es-ca.crt ] || install -m 644 conf/signap-es-ca.crt "$ES_CA"
  chown logstash:logstash "$SEQ" "$QDIR"
  Y=$YEDEK/$(date +%Y%m%d-%H%M%S); mkdir -p "$Y"; chmod 700 "$YEDEK" "$Y"; cp -a "$LSETC/pipelines.yml" "$Y/"; [ -d "$LSETC/signap-live" ] && cp -a "$LSETC/signap-live" "$Y/"
  echo "== Yedek: $Y"
  rm -rf "$LSETC/signap-live"; cp -a "$T/etc/signap-live" "$LSETC/"
  echo "== Yapılandırma sınanıyor (çalışan Logstash durdurulmadan)"
  mkdir "$T/data"; chown -R logstash "$T/data"; chgrp logstash "$T/etc"
  # ${ES_PWD} gibi değişkenler servis ortam dosyasından geliyorsa sınama da görsün
  set -a; for f in /etc/default/logstash /etc/sysconfig/logstash; do [ -f "$f" ] && . "$f"; done; set +a
  if ! runuser -u logstash -- "$LSBIN" --path.settings "$T/etc" --path.data "$T/data" -t > "$T/test.log" 2>&1 || ! grep -q "Configuration OK" "$T/test.log"; then
    grep -E "ERROR|FATAL|rror" "$T/test.log" | tail -5; rm -rf "$LSETC/signap-live"; [ -d "$Y/signap-live" ] && cp -a "$Y/signap-live" "$LSETC/"
    echo "HATA: yapılandırma geçersiz; çalışan Logstash'e dokunulmadı"; return 1; fi
  echo "   Configuration OK"
  cp "$T/etc/pipelines.yml" "$LSETC/pipelines.yml"
  yeniden_baslat
  for i in $(seq 1 $BEKLE); do ok=1; for x in $PORTLAR; do dinliyor ${x%:*} ${x#*:} || ok=0; done; [ $ok = 1 ] && break; sleep 3; done
  if [ $ok = 1 ]; then
    for i in $(seq 1 15); do C=$(calismayan conf/pipelines.yml); [ -z "$C" ] && break; sleep 4; done
    if [ -n "$C" ]; then
      echo "HATA: çalışmayan SignaP pipeline'ı: $(echo $C)"; journalctl -u logstash --since "-5 min" --no-pager 2>/dev/null | grep -E '\[ERROR\]' | cut -c1-400 | tail -5
      echo "Geri alınıyor"; geri_al; return 1; fi
    M=$(calismayan "$LSETC/pipelines.yml"); [ -z "$M" ] || uyari "mevcut pipeline çalışmıyor: $(echo $M)  (./kur.sh geri-al ile dönebilirsiniz)"
    echo "KURULDU. Dinlenen portlar: $(echo $PORTLAR)"; echo "Mevcut pipeline'larınızın da çalıştığını kontrol edin: curl -s localhost:9600/_node/pipelines?pretty | grep '\" :'"
  else journalctl -u logstash -n 30 --no-pager 2>/dev/null | tail -30; echo "HATA: portlar açılmadı, geri alınıyor"; geri_al; return 1; fi
}
case "${1:-}" in kontrol) sirlar; kontrol ;; kur) kur ;; geri-al) geri_al ;; *) sed -n 2,6p "$0"; exit 2 ;; esac
