"""Logstash ayar dosyasını okur (Logstash'in grammar.treetop kurallarıyla); eklentilerin dosyadaki yerini ve ayarlarını verir.
Anlayamadığı bir şey görürse AyarHatasi verir: araç o durumda hiçbir dosyayı değiştirmez."""
import re

AD = re.compile(r"[A-Za-z0-9_-]+")


class AyarHatasi(Exception):
    pass


class Eklenti(object):
    def __init__(self, bolum, ad, bas):
        self.bolum, self.ad, self.bas, self.son, self.ayar = bolum, ad, bas, None, {}     # ayar: ad -> (değer metni, bas, son)

    def deger(self, ad, varsayilan=None):
        """Tırnaksız düz değer"""
        if ad not in self.ayar:
            return varsayilan
        v = self.ayar[ad][0]
        return v[1:-1] if v[:1] in "\"'" else v


class Okuyucu(object):
    def __init__(self, metin):
        self.m, self.i, self.eklentiler = metin, 0, []

    def hata(self, ne):
        raise AyarHatasi("satır %d: %s" % (self.m.count("\n", 0, self.i) + 1, ne))

    def bosluk(self):
        while self.i < len(self.m):
            c = self.m[self.i]
            if c.isspace():
                self.i += 1
            elif c == "#":
                j = self.m.find("\n", self.i)
                self.i = len(self.m) if j < 0 else j + 1
            else:
                return

    def bak(self, s):
        return self.m.startswith(s, self.i)

    def bekle(self, s):
        self.bosluk()
        if not self.bak(s):
            self.hata("'%s' bekleniyordu" % s)
        self.i += len(s)

    def isim(self):
        self.bosluk()
        e = AD.match(self.m, self.i)
        if not e:
            self.hata("ad bekleniyordu")
        self.i = e.end()
        return e.group()

    def tirnak(self, t):
        self.i += 1
        while self.i < len(self.m):
            if self.m.startswith("\\" + t, self.i):
                self.i += 2
            elif self.m[self.i] == t:
                self.i += 1
                return
            else:
                self.i += 1
        self.hata("kapanmayan tırnak")

    def deger(self):
        self.bosluk()
        c = self.m[self.i:self.i + 1]
        if c and c in "\"'":
            self.tirnak(c)
        elif c == "[":
            self.i += 1
            self.bosluk()
            while not self.bak("]"):
                self.deger()
                self.bosluk()
                if self.bak(","):
                    self.i += 1
                    self.bosluk()
                elif not self.bak("]"):
                    self.hata("listede ',' ya da ']' bekleniyordu")
            self.i += 1
        elif c == "{":
            self.i += 1
            self.bosluk()
            while not self.bak("}"):
                self.deger()
                self.bekle("=>")
                self.deger()
                self.bosluk()
            self.i += 1
        else:
            e = re.compile(r"-?[0-9]+(\.[0-9]*)?(?![A-Za-z_])|[A-Za-z0-9_-]+").match(self.m, self.i)
            if not e:
                self.hata("değer bekleniyordu")
            self.i = e.end()
            j = self.i
            self.bosluk()
            if self.bak("{"):                       # codec => json { ... }
                self.ayarlar(Eklenti("", e.group(), j))
            else:
                self.i = j

    def ayarlar(self, ek):
        self.bekle("{")
        self.bosluk()
        while not self.bak("}"):
            if self.m[self.i:self.i + 1] in ("\"", "'") and self.i < len(self.m):
                b = self.i
                self.tirnak(self.m[self.i])
                ad = self.m[b + 1:self.i - 1]
            else:
                b = self.i
                ad = self.isim()
            self.bekle("=>")
            self.bosluk()
            v = self.i
            self.deger()
            if ad in ek.ayar:
                ek.ayar[ad] = (ek.ayar[ad][0], ek.ayar[ad][1], ek.ayar[ad][2], True)
            else:
                ek.ayar[ad] = (self.m[v:self.i], b, self.i)
            self.bosluk()
        self.i += 1

    def kosul(self):
        """if ile { arası: tırnak ve /düzenli ifade/ içindeki süslü parantezler atlanır"""
        while self.i < len(self.m):
            self.bosluk()
            c = self.m[self.i:self.i + 1]
            if c == "{":
                return
            if c and c in "\"'/":
                self.tirnak(c)
            else:
                self.i += 1
        self.hata("koşuldan sonra '{' bekleniyordu")

    def govde(self, bolum):
        self.bekle("{")
        self.bosluk()
        while not self.bak("}"):
            b = self.i
            ad = self.isim()
            if ad == "if":
                self.kosul()
                self.govde(bolum)
            elif ad == "else":
                self.bosluk()
                e = re.compile(r"if\b").match(self.m, self.i)
                if e:
                    self.i = e.end()
                    self.kosul()
                self.govde(bolum)
            else:
                ek = Eklenti(bolum, ad, b)
                self.ayarlar(ek)
                ek.son = self.i
                self.eklentiler.append(ek)
            self.bosluk()
        self.i += 1

    def oku(self):
        self.bosluk()
        while self.i < len(self.m):
            ad = self.isim()
            if ad not in ("input", "filter", "output"):
                self.hata("input, filter ya da output bekleniyordu: " + ad)
            self.govde(ad)
            self.bosluk()
        return self.eklentiler


def oku(metin):
    return Okuyucu(metin).oku()
