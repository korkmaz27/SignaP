# 🛡️ SignaP - Log Bütünlük ve Aralık Toplu Doğrulama Platformu

> **Zero External Dependencies** • Pure Python 3 Standard Library • RFC 8785 (JCS) • RFC 6962 (Merkle Tree) • WORM S3 Object Lock • RFC 3161

**SignaP**, kurumsal bilgi güvenliği ve yasal uyumluluk (ISO 27001 Madde A.12.4, 5651 Sayılı Kanun) standartları doğrultusunda log akışlarının değiştirilemezliğini, ardışık zaman damgası bütünlüğünü ve kriptografik inkar edilemezliğini garanti altına alan bağımsız aralık doğrulama platformudur.

---

## 🏛️ Mimari ve Çalışma Mantığı

SignaP, ham log verilerini bünyesinde depolamaz. Ham loglar merkezi arama kümesinde (Elasticsearch) tutulurken; veri akışından geçen her olay bellekte kanonikleştirilerek bloklar halinde mühürlenir ve sadece Merkle kökleri ile kriptografik imzalar WORM kasasında kilitlenir.

```mermaid
flowchart LR
    subgraph INGESTION ["📥 Veri Giriş Katmanı"]
        KAFKA["Kafka Broker\n(Listener Port 9093)"]
        LOGSTASH["Logstash HTTP Push\n(Platform Listener)"]
    end

    subgraph ENGINE ["⚙️ SignaP Bütünlük Motoru"]
        CANONICAL["RFC 8785 (JCS)\nKanonikleştirme"]
        MERKLE["RFC 6962\nMerkle Ağacı (5 dk)"]
        SEALER["Pencere Mühürleme\n& ECDSA İmzalama"]
    end

    subgraph STORAGE ["🗄️ Güvenli Depolama"]
        ES["Elasticsearch 9.x\n(PIT & Log Deposu)"]
        WORM["S3 Object Lock\n(WORM Kasası - 365 Gün)"]
        LOCAL["Yerel Mühürleme\nKuyruğu"]
    end

    INGESTION --> CANONICAL --> MERKLE --> SEALER
    SEALER --> WORM
    SEALER --> LOCAL
    ENGINE <--> ES
```

---

## 🚀 Temel Özellikler

### 1. 🛡️ Kriptografik Aralık ve Bütünlük Doğrulama
* **RFC 8785 (JCS):** JSON Canonicalization Scheme ile anahtar sıralaması, boşluksuz biçimlendirme ve UTF-8/UTF-16 deterministik hash üretimi.
* **RFC 6962 Merkle Ağacı:** 5 dakikalık gruplar halinde logların yaprak düğümlere dönüştürülmesi ve ardışık pencere zinciri oluşturulması.
* **Erken Doğrulama & Toplu Denetim:** Milyonlarca log kaydının saniyeler içinde bütünlüğünün, offset sürekliliğinin ve yetkisiz müdahalelerin tespit edilmesi.

### 2. 📥 Çoklu Veri Entegrasyonu (Data Ingestion)
* **Kafka Entegrasyonu:** Platform, belirtilen Kafka Broker dinleyicisine (örn: port 9093) doğrudan bağlanarak `LogAppendTime` pencerelerini okur.
* **Logstash Entegrasyonu:** Logstash platforma veri gönderir; platformun hangi yerel porttan dinleme yapacağı esnek olarak seçilebilir.
* **Canlı SLA ve Sağlık İzleme:** Son veri geliş zamanına göre renk kodlu uyarılar (3 dk: 🟢 Aktif, 3-10 dk: 🟡 Gecikme, >10 dk: 🔴 Kritik Kesinti).

### 3. 🔎 Elasticsearch 9.x API Entegrasyonu & KQL Arama
* **REST API & PIT Desteği:** Elasticsearch 9.5.x Point-in-Time (PIT) ve `search_after` taraması.
* **"Arama & Kısayol" Ekranı:** Serbest metin veya KQL (`status: 500`, `action: "auth_failure"`) sorguları entegre Elasticsearch API'sine iletilir ve sonuçlar gerçek zamanlı listelenir.
* **Tek Tıkla Doğrulama:** Bulunan log aralığı doğrudan WORM toplu doğrulama kuyruğuna aktarılabilir.

### 4. 🔐 Gelişmiş Kimlik Doğrulama & Yetkilendirme
* **Yerel Hesaplar:** PBKDF2-HMAC-SHA256 (600.000 iterasyon) ile korunan kullanıcılar.
* **Kurumsal SSO & Dizin Entegrasyonları:**
  * **LDAP & LDAPS:** Active Directory / OpenLDAP güvenli dizin doğrulaması.
  * **SAML 2.0:** Okta, Azure AD, PingIdentity kurumsal SSO.
  * **OpenID Connect (OIDC / OAuth2):** Microsoft Entra ID, Keycloak token doğrulama.
* **Rol Bazlı Erişim (RBAC):** `admin` (tam yönetim), `auditor` (denetim ve raporlama), `restricted` (içerik maskeli doğrulamacı).

### 5. 🗄️ S3 / WORM Nesne Kilidi
* AWS S3 Object Lock (`COMPLIANCE` / `GOVERNANCE`) modu ile 365 gün yasal saklama garantisi.
* Arayüz üzerinden anlık Enable / Disable yönetimi.

### 6. ⏱️ NTP Atomik Saat Senkronizasyonu
* RFC 5905 SNTP sorgulama motoru (milisaniseler düzeyinde sapma/drift kontrolü).
* Çoklu zaman dilimi desteği (Europe/Istanbul UTC+03:00, UTC vb.).

### 7. 📡 Çok Hedefli Syslog SIEM İletimi
* RFC 5424 standartlarında yapılandırılmış güvenlik olaylarının merkezi SIEM sistemlerine UDP iletimi.

---

## 💻 Kurulum ve Hızlı Başlangıç

### 🚀 Tek Satırda Otomatik Kurulum (`install.sh`)

SignaP, işletim sistemi paketlerini (Python 3, OpenJDK 17, OpenSSL vb.) kuran, dahili Kamu SM zaman damgası kütüphanelerini yapılandıran, TLS sertifikalarını oluşturan ve platformu `systemd` servisi olarak sistem başlangıcına (`systemctl enable --now signap`) ekleyen tek satırlık bir kurulum betiğine sahiptir.

#### Açık Depo (Public) ile Kurulum:
```bash
curl -sfL https://raw.githubusercontent.com/muduran-lgtm/SignaP/main/install.sh | sudo bash -
```

#### Özel Depo (Private - GitHub PAT Token ile) Kurulum:
Eğer depo özel erişimde ise GitHub Personal Access Token (PAT) ortam değişkeni ile kurulum yapabilirsiniz:
```bash
GITHUB_TOKEN="github_pat_..." curl -sfL https://raw.githubusercontent.com/muduran-lgtm/SignaP/main/install.sh | sudo -E bash -
```

#### Otomatik Kurulum Betiğinin Sağladıkları:
1. **Paket Yöneticisi & Bağımlılık Tespiti:** Ubuntu/Debian (`apt`), RHEL/CentOS/Rocky/Alma (`dnf`/`yum`) ve SUSE (`zypper`) dağıtımlarında `python3`, `openjdk-17-jre-headless`, `openssl`, `ca-certificates`, `curl`, `git` araçlarını otomatik kurar.
2. **Kamu SM Zaman Damgası Bundle:** Dahili TÜBİTAK Kamu SM İstemci Konsol Kütüphanesini (`tss-client-console-3.1.19`) ve Java ortamını hazır hale getirir.
3. **TLS / SSL Güvenliği:** 9443 HTTPS portu için self-signed TLS sertifikalarını otomatik üretir.
4. **Systemd Servis Yönetimi:** `/etc/systemd/system/signap.service` dosyasını oluşturur ve işletim sistemi yeniden başladığında otomatik çalışacak şekilde (`systemctl enable`) servisi devreye alır.
5. **Web Erişimi:** Kurulum tamamlandığında güvenli web arayüzü **https://<SUNUCU-IP>:9443** adresinde anında hizmet vermeye başlar.

---

### 🛠️ Manuel Kurulum (Geliştirici Modu)

SignaP, harici hiçbir `pip` paketine ihtiyaç duymaz. Standart Python 3.10+ kurulu olması yeterlidir.

```bash
# 1. Depoyu klonlayın
git clone https://github.com/muduran-lgtm/SignaP.git
cd SignaP

# 2. Platformu başlatın
python3 run_server.py
```

Sunucu varsayılan olarak güvenli HTTPS bağlantısıyla **port 9443** üzerinde ayağa kalkar:
👉 **https://127.0.0.1:9443** *(veya https://localhost:9443)*

---

## 👤 Varsayılan Kullanıcı Giriş Bilgileri

| Kullanıcı Adı | Parola | Rol | Yetkiler |
| :--- | :--- | :--- | :--- |
| **admin** | `Admin123!` | `admin` | Tüm sistem, entegrasyonlar ve kullanıcı yönetimi |
| **auditor** | `Auditor123!` | `auditor` | Doğrulama çalıştırma, rapor indirme, log görüntüleme |
| **restricted_user** | `Restricted123!` | `restricted` | Yalnızca özet doğrulama (olay içerikleri maskelenir) |

---

## 🧪 Birim Testlerini Çalıştırma

Platform, 129 adet kapsamlı birim ve entegrasyon testine sahiptir:

```bash
python3 -m unittest discover -s integrity_verifier/tests -v
```

Çıktı Özeti:
```text
Ran 129 tests in 11.295s
OK
```

---

## 📂 Dizin Yapısı

```
SignaP/
├── run_server.py                    # Üst seviye başlatıcı betik
├── README.md                        # Dokümantasyon
├── .gitignore                       # Git yoksayma kuralları
└── integrity_verifier/              # Ana platform paketi
    ├── __init__.py
    ├── run_server.py                # Sunucu yürütme kodu
    ├── api/                         # REST API rotaları, auth ve oturum yönetimi
    ├── core/                        # RFC 8785 JCS, RFC 6962 Merkle, ECDSA crypto
    ├── engine/                      # Aralık doğrulama motoru, Elasticsearch client
    ├── frontend/                    # Single-Page Web UI (HTML, CSS, JS, SVG Logo)
    ├── reports/                     # NTP istemcisi, Syslog iletici, PDF kanıt üretici
    ├── sealer/                      # Zaman pencereli Merkle mühürleme servisi
    ├── storage/                     # Yerel WORM depolama kuyruğu
    ├── tests/                       # 115 adet birim ve entegrasyon testi
    └── verifier/                    # Bağımsız offline doğrulama motoru
```

---

## ⚖️ Yasal Uygunluk ve Standartlar
* **ISO/IEC 27001:** Madde A.12.4 (Loglama ve İzleme), A.12.4.4 (Saat Senkronizasyonu)
* **5651 Sayılı Kanun:** Zaman damgalı log saklama ve dijital imza zorunlulukları
* **RFC 8785:** JSON Canonicalization Scheme (JCS)
* **RFC 6962:** Certificate Transparency / Binary Merkle Hash Trees
* **RFC 3161:** Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)
* **RFC 5424:** The Syslog Protocol
