# Logstash tarafı

Logstash'ten geçen **her log türü kendiliğinden** mühürlenir: var olan kaynaklar da sonradan eklenenler de. Logstash'ten geçmeyen log mühürlenmez.

| Klasör | Ne zaman |
|---|---|
| `sunucu/` | **Normal sunucuda çalışan Logstash (varsayılan).** Müşterinin mevcut agent, syslog, beats hatlarına mühürleme ekler |
| `eck/` | Logstash Kubernetes'te (ECK) çalışıyorsa |
| `port-modu/` | SignaP için ayrı syslog portları açılacaksa (çok yüksek hacim) |

## Normal sunucuya kurulum
Paket bir kez üretilir, bütün Logstash sunucularında aynen kullanılır:

    ./paketle.sh signap-listener.crt          # -> signap-logstash.tar.gz

Her Logstash sunucusunda, **tek tek**:

    tar xzf signap-logstash.tar.gz && cd signap-logstash
    ./kur.sh ayarla        # sunucu numarası HER SUNUCUDA FARKLI olmalı: 0, 1, 2 ...
    ./kur.sh es-hazirla    # küme başına bir kez, Elasticsearch yöneticisiyle
    ./kur.sh plan          # hiçbir şeyi değiştirmez; farkı gösterir
    ./kur.sh kur           # sınar, yedekler, kurar; hat çalışmazsa kendisi geri alır
    ./kur.sh kontrol       # sonradan hat ya da çıktı eklendiyse söyler
    ./kur.sh geri-al       # eklenen satırları birebir çıkarır

`kur` Logstash'i bir kez yeniden başlatır. Eklenen satırlar `>>> SIGNAP-HAT` işaretlidir, müşterinin kendi satırları değişmez.

| Müşterinin çıktısı | Ne olur |
|---|---|
| Data stream'e yazıyor | Kayıt aynı akışa numaralı yazılır ve doğrudan mühürlenir |
| Normal indekse yazıyor, kendi `document_id`'si ya da `pipeline`'ı var | Çıktıya dokunulmaz; ham kopya `logs-<ad>_ham-default` akışında mühürlenir (ek disk) |

Logstash'in Elasticsearch kullanıcısı `logs-*` akışlarına (`_ham` dahil) ve Elastic Defend varsa `.logs-endpoint.*` akışlarına yazabilmelidir (`create_doc`, `auto_configure`).
Yetki eksikse Logstash o kaydı sonsuza kadar yeniden dener ve hat durur; `kur` bunu kurmadan önce denetler.

Yeni bir **tür** ya da **sunucu** eklenince hiçbir şey yapmak gerekmez. Yeni bir **hat ya da elasticsearch çıktısı** eklenince `./kur.sh plan` ve `./kur.sh kur` yeniden çalıştırılır.
Kibana'dan yönetilen hatlar (Central Pipeline Management) ve `config.string` desteklenmez; araç bunları görünce durur.

## Ortak dosyalar
- `muhur.rb`: neyin, hangi metinle mühürleneceğine karar verir. Satır okuyan girdilerde satırın kendisi, alanlı olaylarda (Elastic Defend, auditd, Windows) alanların JSON metni mühürlenir. `elastic_agent*` mühürlenmez.
- `kopya_turleri.txt`: entegrasyonu ES'te kayıt atan ya da `_id` değiştiren türler; bunların ham kopyası `<tür>_ham` akışında mühürlenir. `tur_tara.py` ile yenilenir. Kayıt atan özel ingest pipeline'larını `es-hazirla` uyarı olarak listeler.
- `es_alan.py`: `integrity` alanını `logs@custom` şablonuna ve var olan akışlara ekler (mevcut içerik korunur). Yapılmazsa SignaP bazı kayıtları bulamaz ve yanlış bozulma gösterir.

## Kubernetes (ECK)
`eck/eck_signap.py`; canlı ayarda `panw` (syslog) ve `agent` adlı iki pipeline bekler, beklediği satırları bulamazsa hiçbir şeyi değiştirmez.
Sıra: `hazirlik`, `es-hazirla`, `deneme hepsi`, `plan otomatik`, `uygula`.

## Durum
- `sunucu/`: laboratuvarda gerçek Logstash ve Elasticsearch ile denendi (30.12.2026): kurulum, tanımsız yeni tür, normal indeks kopyası, geri alma,
  yeniden kurulum; 1000'er logda kayıp yok. **Denenmeyenler:** yüksek yük, `elastic_agent` girdisi olan bir hat, SignaP'ın uzun süre kapalı kalması.
- `eck/`: kaynak listeli mod sahada çalışıyor. Otomatik mod, `plan-hiz` ve ikinci mühür şeridi gerçek ortamda henüz denenmedi;
  önce `deneme-otomatik` / `deneme-hiz` çalıştırın.
