"""
Gerçek Kamu SM ile TEK zaman damgası denemesi (1 kontör harcar). Arayüzde kaydedilmiş bilgileri ve proxy ayarını kullanır;
parolayı ekrana yazmaz. SignaP sunucusunda:
    cd /opt/signap && python3 -m integrity_verifier.tools.kamusm_deneme
"""
import json
import os
import re
import sys
import time

from integrity_verifier.engine.kamusm_manager import KamuSmManager, inspect_token
from integrity_verifier.engine.proxy_manager import ProxyManager

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


def clean(text, secret):
    lines = [l for l in str(text).splitlines() if l.strip() and not re.match(r"\s+at |log4j:|Picked up", l)]
    out = "\n     ".join(lines[:12])
    return out.replace(secret, "***") if secret else out


def main():
    km, pm = KamuSmManager(os.path.join(DATA, "kamusm")), ProxyManager(os.path.join(DATA, "proxy"))
    c = km.config
    pw = c.get("customer_pass") or ""
    print(f"Sunucu : {c['tss_url']}:{c['tss_port']}   Özet: {c['hash_algo']}   Müşteri no: {'var' if c['customer_no'] else 'YOK'}"
          f"   Parola: {'var' if pw else 'YOK'}   Proxy: {'açık' if pm.is_enabled() else 'kapalı'}")
    if not (c["customer_no"] and pw):
        sys.exit("Önce arayüzden Kamu SM bilgilerini kaydedin.")
    before = km.query_credit(proxy_manager=pm)
    print("1) Kontör sorgusu:", before.get("credit") if before["success"] else "BAŞARISIZ - " + clean(before["error"], pw))
    if not before["success"]:
        sys.exit("Bağlantı ya da kimlik bilgisi sorunlu; damga denenmedi, kontör harcanmadı.")
    if input("2) 1 kontör harcanarak gerçek damga alınacak. Devam? (evet/hayır) ").strip().lower() != "evet":
        sys.exit("Vazgeçildi.")
    d = os.path.expanduser(f"~/kamusm-deneme-{time.strftime('%Y%m%d-%H%M%S')}")
    os.makedirs(d, mode=0o700)
    path = os.path.join(d, "deneme.json")
    with open(path, "w") as f:
        json.dump({"signap": "Kamu SM deneme", "zaman": time.strftime("%Y-%m-%dT%H:%M:%S%z")}, f)
    res = km.sign_epoch_file(path, proxy_manager=pm, max_retries=1)
    print("   Damga dosyası:", "OLUŞTU" if res["success"] else "OLUŞMADI - " + clean(res["error"], pw))
    after = km.query_credit(proxy_manager=pm)
    print(f"3) Kontör: {before.get('credit')} -> {after.get('credit')}")
    if not res["success"]:
        sys.exit("SONUÇ: BAŞARISIZ." + (" Kontör düştü: sunucu damgayı verdi ama istemci cevabı işleyemedi."
                                        if after.get("success") and after["credit"] < before["credit"] else ""))
    t = inspect_token(path, path + ".zd")
    print(f"4) Damga içeriği (openssl): okunabildi={t['parsed']} dosyayla eşleşiyor={t['imprint_ok']} imza sağlam={t['signature_ok']}"
          f"\n   zaman={t.get('time')} özet={t.get('hash_algorithm')} imzalayan anahtar={t.get('signer_key')}\n   {t.get('signer')}")
    v = km.verify_epoch_file(path)
    print(f"5) SignaP doğrulaması: {'GEÇERLİ' if v['valid'] else 'GEÇERSİZ'} - {clean(v.get('details') or v.get('message'), pw)}")
    with open(path, "a") as f:
        f.write(" ")
    t2, v2 = inspect_token(path, path + ".zd"), km.verify_epoch_file(path)
    print(f"6) Dosya bozulunca: {'YAKALANDI' if t2['imprint_ok'] is False and not v2['valid'] else 'YAKALANMADI'}")
    ok = v["valid"] and t["imprint_ok"] and t["signature_ok"] and not v2["valid"]
    print(f"SONUÇ: {'BAŞARILI' if ok else 'EKSİK - bu çıktıyı gönderin'}   Dosyalar: {d}")


if __name__ == "__main__":
    main()
