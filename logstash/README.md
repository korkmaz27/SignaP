# Logstash tarafı

`muhur.rb`: Logstash'ten geçen **her log türünü kendiliğinden** mühürler; yeni bir tür eklendiğinde ayar gerekmez.

| Tür | Ne olur |
|---|---|
| Çoğu tür | Doğrudan mühürlenir |
| `kopya_turleri.txt` içindekiler (entegrasyonu ES'te kayıt atar ya da `_id` değiştirir) | Asıl kayıt eskisi gibi yazılır, ham kopyası `<tür>_ham` akışında mühürlenir |
| `elastic_agent*` | Mühürlenmez (agent'ın kendi çalışma kayıtları) |

Mühürlenen metin: satır okuyan girdilerde (dosya, syslog, API) satırın kendisi, alanlı olaylarda (Elastic Defend, auditd, Windows) alanların JSON metni.

Logstash'ten geçmeyen log mühürlenmez.

**Zorunlu Elasticsearch hazırlığı:** `logs@custom` bileşen şablonuna `integrity` alanları eklenmeli (mevcut içerik korunarak):
`"integrity":{"properties":{"source":{"type":"keyword"},"partition":{"type":"long"},"seq":{"type":"long"},"original":{"type":"keyword","index":false,"doc_values":false}}}`.
Elastic Defend gibi entegrasyonlar tanımadığı alanı indekslemez; bu adım yapılmazsa SignaP mühürlü kaydı ES'te bulamaz ve yanlış bozulma gösterir.

Listeyi yenilemek: `tur_tara.py`. Elastic dışı, kayıt atan özel bir ingest pipeline'ı varsa türünü listeye elle ekleyin.

## eck/
`eck_signap.py`: Kubernetes (ECK) üzerindeki Logstash'i SignaP'a bağlar. Canlı ayarda `panw` (syslog) ve `agent` adlı iki
pipeline bekler; beklediği satırları bulamazsa hiçbir şeyi değiştirmeden durur. Yeni kurulum: `hazirlik`, `deneme hepsi`, `plan otomatik`, `uygula`.

**Durum:** kaynak listeli mod sahada çalışıyor. Otomatik mod, `plan-hiz` ve ikinci mühür şeridi yalnızca sahte bir ortamda sınandı;
gerçek Logstash'te önce `deneme-otomatik` / `deneme-hiz` çalıştırın.
