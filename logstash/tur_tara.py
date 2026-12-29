#!/usr/bin/env python3
"""kopya_turleri.txt dosyasını üretir: ES'te kayıt atan (drop) ya da _id değiştiren Elastic entegrasyon türleri.
  git clone --depth 1 https://github.com/elastic/integrations /tmp/integrations
  python3 -I tur_tara.py /tmp/integrations > kopya_turleri.txt
"""
import glob, os, re, sys

ID = r"(target_field|field):\s*['\"]?_id['\"]?\s*$|ctx\._id\s*=|ctx\[['\"]_id['\"]\]\s*="
tur = set()
for d in glob.glob(os.path.join(sys.argv[1], "packages/*/data_stream/*")):
    boru = glob.glob(d + "/elasticsearch/ingest_pipeline/*")
    if not boru: continue
    m = open(d + "/manifest.yml", encoding="utf-8").read()
    if not re.search(r"^type:\s*logs", m, re.M): continue
    ds = re.search(r"^dataset:\s*(\S+)", m, re.M)
    t = "\n".join(open(f, encoding="utf-8", errors="replace").read() for f in boru)
    if re.search(ID, t, re.M) or re.search(r"^\s*-\s*drop:", t, re.M):
        tur.add(ds[1].strip("'\"") if ds else d.split("/")[-3] + "." + os.path.basename(d))
print("\n".join(sorted(tur)))
