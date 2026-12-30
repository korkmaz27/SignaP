#!/usr/bin/env bash
# Her Logstash node'u için kendi içinde yeterli bir kurulum paketi üretir (parola/token İÇERMEZ).
#   ./kurum/paketle.sh kurum/kurum.json es-ca.crt signap-listener.crt
# es-ca.crt: Elasticsearch'ün CA sertifikası; node'larda zaten varsa yerine  -  yazın (es_ca_path kullanılır). signap-listener.crt: SignaP'ın dinleyici sertifikası
#   (signap'ta: /opt/signap/integrity_verifier/data/sealer/tls/listener.crt)
set -euo pipefail
[ $# = 3 ] || { sed -n 2,6p "$0"; exit 2; }
HERE=$(cd "$(dirname "$0")/.." && pwd)
TOPO=$(realpath "$1"); ESCA=$2; [ "$ESCA" = - ] || ESCA=$(realpath "$ESCA"); SIGC=$(realpath "$3")
if grep -qE '"(https://)?(ES[0-9]|LS[0-9]_IP|SIGNAP_IP)' "$TOPO"; then echo "HATA: $TOPO içinde doldurulmamış örnek adresler var"; exit 1; fi
for c in "$ESCA" "$SIGC"; do [ "$c" = - ] && continue; openssl x509 -in "$c" -noout -checkend 2592000 >/dev/null || { echo "HATA: $c geçersiz ya da 30 gün içinde bitiyor"; exit 1; }; done
OUT=$HERE/kurum/cikti; rm -rf "$OUT"; mkdir -p "$OUT/conf"
python3 "$HERE/gen_live_config.py" "$TOPO" "$OUT/conf"
SIG=$(cat "$OUT/conf/SIGNAP_HOST")
openssl x509 -in "$SIGC" -noout -ext subjectAltName | grep -qwF "$SIG" || { echo "HATA: SignaP sertifikasında $SIG yok; Logstash bağlanamaz"; exit 1; }
for d in "$OUT"/conf/*/; do n=$(basename "$d"); P=$OUT/signap-$n; mkdir -p "$P/conf"
  cp "$d"/*.conf "$d"/seq.rb "$d"/pipelines.yml "$P/conf/"; cp "$OUT/conf/es-hosts.txt" "$P/conf/"
  [ -f "$d/PARTS.json" ] && cp "$d/PARTS.json" "$P/conf/"
  [ "$ESCA" = - ] || cp "$ESCA" "$P/conf/signap-es-ca.crt"; cp "$SIGC" "$P/conf/signap-listener.crt"
  python3 - "$TOPO" > "$P/conf/ayar.env" <<'PY'
import json, sys
t = json.load(open(sys.argv[1]))
print(f"ES_USER='{t.get('es_user', 'logstash_internal')}'\nES_CA='{t.get('es_ca_path', '/etc/logstash/certs/ca.crt')}'\nQDIR='{t.get('queue_dir', '/data/logstash-queue')}'\nES_PWVAR='{t.get('es_password_var', '')}'")
PY
  cp "$HERE/kurum/kur.sh" "$P/"; chmod +x "$P/kur.sh"
  tar -C "$OUT" -czf "$OUT/signap-$n.tar.gz" "signap-$n"; echo "paket: kurum/cikti/signap-$n.tar.gz  ->  $(cat "$d/HOST")"
done
