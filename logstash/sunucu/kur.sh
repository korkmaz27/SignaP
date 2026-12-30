#!/usr/bin/env bash
# Logstash sunucusunda (root) çalışır. Müşterinin MEVCUT hatlarına mühürleme ekler: agent, syslog, beats ... Elasticsearch'e yazan her şey.
#   ./kur.sh ayarla       bu sunucunun ayarlarını sorar (ayar.json; parola ve token yazılmaz)
#   ./kur.sh es-hazirla   Elasticsearch'te integrity alanlarını tanımlar (yönetici kullanıcı ister; küme başına bir kez)
#   ./kur.sh plan         hiçbir şeyi değiştirmez: neyin mühürleneceğini ve dosyalardaki farkı gösterir
#   ./kur.sh kur          kontrol + sınama + yedek + kurulum; hatlar çalışmazsa kendisi geri alır
#   ./kur.sh kontrol      kuruluysa sonradan eklenen ve mühürlenmeyen çıktı var mı, hatlar çalışıyor mu
#   ./kur.sh geri-al      eklenen satırları birebir çıkarır; kuyruktaki loglar işlenir
set -uo pipefail
command -v python3 >/dev/null || { echo "HATA: python3 yok"; exit 1; }
[ "$(id -u)" = 0 ] || [ -n "${SIGNAP_SINAMA:-}" ] || { echo "HATA: root ile çalıştırın"; exit 1; }
set -a; for f in /etc/default/logstash /etc/sysconfig/logstash; do [ -r "$f" ] && . "$f"; done; set +a    # ayardaki ${DEGISKEN}ler için
exec env PYTHONIOENCODING=utf-8 PYTHONDONTWRITEBYTECODE=1 python3 "$(dirname "$(readlink -f "$0")")/signap_logstash.py" "$@"
