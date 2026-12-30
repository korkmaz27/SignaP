"""Elasticsearch'te integrity.* alanlarını aranabilir yapar; eksikse SignaP mühürlü kaydı bulamaz ve yanlış bozulma gösterir.

Bazı entegrasyonlar (Elastic Defend gibi) tanımadığı alanı indekslemez. logs@custom şablonunun mevcut içeriği KORUNUR, yalnızca integrity
eklenir. Var olan akışlara aynı tanım hemen eklenir; indeks yeniden açılmaz, kayıt değişmez.
iste(metot, yol, gövde ya da None) -> (HTTP kodu, sözlük)
"""
import re

ALAN = {"properties": {"source": {"type": "keyword"}, "partition": {"type": "long"}, "seq": {"type": "long"},
                       "original": {"type": "keyword", "index": False, "doc_values": False}}}
GEREKLI = {"source": "keyword", "seq": "long"}


def sablon(iste, yaz):
    kod, r = iste("GET", "/_component_template/logs@custom", None)
    if kod not in (200, 404):
        raise RuntimeError("logs@custom okunamadı: HTTP %s" % kod)
    c = r["component_templates"][0]["component_template"] if kod == 200 else {"template": {}}
    p = c.setdefault("template", {}).setdefault("mappings", {}).setdefault("properties", {})
    if p.get("integrity") == ALAN:
        return "tamam"
    if not yaz:
        return "eksik"
    p["integrity"] = ALAN
    kod, r = iste("PUT", "/_component_template/logs@custom", {a: c[a] for a in ("template", "version", "_meta", "deprecated") if a in c})
    if kod != 200:
        raise RuntimeError("logs@custom yazılamadı: HTTP %s %s" % (kod, r.get("error", {}).get("reason", "")))
    return "eklendi"


def uygula(iste, yaz=True, yaz_ekrana=print):
    """-> sorunların listesi. yaz=False: hiçbir şeyi değiştirmez."""
    sorun, durum = [], sablon(iste, yaz)
    yaz_ekrana("  logs@custom şablonunda integrity alanı: " + durum)
    if durum == "eksik":
        sorun.append("logs@custom şablonunda integrity alanı yok")
    kod, r = iste("GET", "/_data_stream/logs-*", None)
    if kod != 200:
        raise RuntimeError("data stream listesi alınamadı: HTTP %s" % kod)
    sablonsuz, eklenen = set(), 0
    kod, t = iste("GET", "/_index_template", None)
    bilen = {x["name"] for x in t.get("index_templates", []) if "logs@custom" in x["index_template"].get("composed_of", [])}
    for a in r.get("data_streams", []):
        ds, ix = a["name"], a["indices"][-1]["index_name"]
        if ds.startswith("logs-elastic_agent"):
            continue
        if kod == 200 and a.get("template") not in bilen and not ds.startswith("logs-signap."):
            sablonsuz.add(a.get("template"))
        k2, m = iste("GET", "/%s/_mapping/field/integrity.*" % ix, None)
        if k2 != 200:
            sorun.append("%s: alan tanımı okunamadı (HTTP %s)" % (ds, k2))
            continue
        var = {x.split(".")[-1]: list(y["mapping"].values())[0].get("type") for x, y in m.get(ix, {}).get("mappings", {}).items() if y.get("mapping")}
        yanlis = [x for x, tip in GEREKLI.items() if var.get(x) not in (None, tip)]
        if yanlis:
            sorun.append("%s: integrity.%s yanlış türde; akışta yeni indeks açılmalı (rollover)" % (ds, yanlis[0]))
        elif any(x not in var for x in GEREKLI):
            if not yaz:
                sorun.append("%s: integrity alanı tanımsız" % ds)
                continue
            ek = {"properties": {"integrity": {"properties": {x: y for x, y in ALAN["properties"].items() if x not in var}}}}
            k3, h = iste("PUT", "/%s/_mapping" % ix, ek)
            if k3 == 200:
                eklenen += 1
            else:
                sorun.append("%s: alan eklenemedi: %s" % (ds, str(h.get("error", {}).get("reason", k3))[:160]))
    if eklenen:
        yaz_ekrana("  %d akışa integrity alanı eklendi" % eklenen)
    for x in sorted(filter(None, sablonsuz)):
        sorun.append("'%s' index şablonu logs@custom'ı kullanmıyor: yeni indekslerde integrity alanını o şablona elle ekleyin" % x)
    kod, r = iste("GET", "/_ingest/pipeline", None)
    for ad, p in sorted(r.items()) if kod == 200 else []:
        if (p.get("_meta") or {}).get("managed") or ad.startswith((".", "logs-elastic_agent", "metrics-", "traces-", "synthetics-")):
            continue
        s = str(p.get("processors", ""))
        if "'drop':" in s or re.search(r"'(target_)?field': '_id'", s):
            sorun.append("ingest pipeline '%s' kayıt atabiliyor ya da _id değiştiriyor; onu kullanan türü kopya_turleri.txt'ye ekleyin" % ad)
    return sorun
