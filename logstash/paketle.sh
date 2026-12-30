#!/usr/bin/env bash
# Bütün Logstash sunucularında aynen kullanılacak tek paketi üretir (parola, token ya da müşteri bilgisi içermez).
#   ./paketle.sh signap-listener.crt [çıktı klasörü]
# signap-listener.crt: SignaP sunucusunda /opt/signap/integrity_verifier/data/sealer/tls/listener.crt
set -euo pipefail
[ $# -ge 1 ] || { sed -n 2,5p "$0"; exit 2; }
H=$(cd "$(dirname "$0")" && pwd); C=$(realpath "$1"); O=$(realpath "${2:-.}")
openssl x509 -in "$C" -noout -checkend 2592000 >/dev/null || { echo "HATA: sertifika geçersiz ya da 30 gün içinde bitiyor"; exit 1; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; D=$T/signap-logstash; mkdir "$D"
cp -r "$H"/sunucu/{kur.sh,signap_logstash.py,hat_ekle.py,lscl.py,seq.rb,ornek-hatlar} "$H"/{muhur.rb,kopya_turleri.txt,es_alan.py} "$D/"
cp "$C" "$D/signap-listener.crt"; chmod +x "$D/kur.sh"
tar -C "$T" -czf "$O/signap-logstash.tar.gz" signap-logstash; echo "paket: $O/signap-logstash.tar.gz"
