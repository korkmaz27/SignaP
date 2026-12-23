#!/usr/bin/env bash
# ==============================================================================
# SignaP - Enterprise Log Integrity & Verification Platform
# One-Line Automated Installer & Service Configurator
#
# Usage:
#   curl -sfL https://raw.githubusercontent.com/korkmaz27/SignaP/main/install.sh | sudo bash -
#
# Optional environment variables:
#   SIGNAP_REPO    GitHub "owner/repo" to install from   (default: korkmaz27/SignaP)
#   SIGNAP_BRANCH  Branch to install / update from        (default: main)
#   GITHUB_TOKEN   Token for private repositories
#   SIGNAP_OFFLINE=1  No internet: install from the directory of this script and do not touch
#                     the package manager (python3, openssl, curl and a Java 17+ runtime must exist)
# ==============================================================================

set -euo pipefail

# ------------------------------------------------------------------------------
# Color Output & Helpers
# ------------------------------------------------------------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

info() {
    echo -e "${CYAN}[INFO]${NC} $*"
}

success() {
    echo -e "${GREEN}[OK]${NC} $*"
}

warn() {
    echo -e "${YELLOW}[WARN]${NC} $*"
}

error() {
    echo -e "${RED}[ERROR]${NC} $*" >&2
}

fatal() {
    echo -e "${RED}[FATAL]${NC} $*" >&2
    exit 1
}

# ------------------------------------------------------------------------------
# Pre-flight Checks
# ------------------------------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
    fatal "Bu kurulum scripti root (sudo) yetkileri ile çalıştırılmalıdır!\nLütfen komutu 'sudo bash' ile çalıştırınız."
fi

clear 2>/dev/null || true
echo -e "${CYAN}${BOLD}"
cat << 'EOF'
  ____  _                      ____  
 / ___|(_) __ _ _ __   __ _  |  _ \ 
 \___ \| |/ _` | '_ \ / _` | | |_) |
  ___) | | (_| | | | | (_| | |  __/ 
 |____/|_|\__, |_| |_|\__,_| |_|    
          |___/                     
  Enterprise Log Integrity & Verification Platform
EOF
echo -e "${NC}"
info "SignaP kurulumu başlatılıyor..."

INSTALL_DIR="/opt/signap"
REPO_SLUG="${SIGNAP_REPO:-korkmaz27/SignaP}"
REPO_BRANCH="${SIGNAP_BRANCH:-main}"
REPO_URL="https://github.com/${REPO_SLUG}.git"
if [ -n "${GITHUB_TOKEN:-}" ]; then
    REPO_URL="https://${GITHUB_TOKEN}@github.com/${REPO_SLUG}.git"
fi
SERVICE_NAME="signap"
APP_PORT=9443

# ------------------------------------------------------------------------------
# 1. Package Manager Detection & System Dependencies
# ------------------------------------------------------------------------------
info "Sistem paket yöneticisi tespit ediliyor ve gerekli paketler kuruluyor..."

install_pkgs_apt() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y --no-install-recommends \
        curl \
        git \
        tar \
        openssl \
        ca-certificates \
        python3 \
        openjdk-17-jre-headless
}

install_pkgs_dnf_yum() {
    local cmd="$1"
    $cmd update -y || true
    $cmd install -y \
        curl \
        git \
        tar \
        openssl \
        ca-certificates \
        python3 \
        java-17-openjdk-headless
}

install_pkgs_pacman() {
    pacman -Sy --noconfirm \
        curl \
        git \
        tar \
        openssl \
        ca-certificates \
        python \
        jre17-openjdk-headless
}

OFFLINE="${SIGNAP_OFFLINE:-0}"
SOURCE_DIR=""
if [ "$OFFLINE" = 1 ]; then
    SOURCE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
    [ -f "$SOURCE_DIR/integrity_verifier/run_server.py" ] || fatal "Çevrimdışı kurulum: SignaP dosyaları $SOURCE_DIR altında bulunamadı."
    for t in python3 openssl curl java; do command -v "$t" >/dev/null || fatal "Çevrimdışı kurulum: '$t' kurulu değil (java: 17+)."; done
    info "Çevrimdışı kurulum: paket yöneticisi ve GitHub kullanılmıyor."
elif command -v apt-get &>/dev/null; then
    install_pkgs_apt
elif command -v dnf &>/dev/null; then
    install_pkgs_dnf_yum "dnf"
elif command -v yum &>/dev/null; then
    install_pkgs_dnf_yum "yum"
elif command -v pacman &>/dev/null; then
    install_pkgs_pacman
else
    warn "Desteklenen bir paket yöneticisi tespit edilemedi (apt/dnf/yum/pacman). Gerekli araçların kurulu olduğu varsayılıyor."
fi

# Verify Python3
if ! command -v python3 &>/dev/null; then
    fatal "Python 3 bulunamadı. Lütfen Python 3.8+ kurunuz."
fi
PYTHON_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
success "Python $PYTHON_VER tespit edildi."

# Verify Java / OpenJDK
if ! command -v java &>/dev/null; then
    fatal "Java çalışma zamanı (JRE 17+) bulunamadı. Lütfen OpenJDK 17 kurunuz."
fi
JAVA_VER=$(java -version 2>&1 | head -n 1)
success "Java Runtime: $JAVA_VER"

# ------------------------------------------------------------------------------
# 2. Clone or Update SignaP Repository
# ------------------------------------------------------------------------------
info "SignaP dosyaları $INSTALL_DIR dizinine kuruluyor..."

if [ "$OFFLINE" = 1 ]; then
    mkdir -p "$INSTALL_DIR"
    if [ "$SOURCE_DIR" != "$INSTALL_DIR" ]; then
        # data/ and certs/ (keys, tokens, sealed records) of an existing installation are never touched
        tar -C "$SOURCE_DIR" --exclude=./.git --exclude=./integrity_verifier/data --exclude=./integrity_verifier/certs -cf - . \
            | tar -C "$INSTALL_DIR" --no-same-owner -xf -
    fi
    success "SignaP dosyaları kopyalandı: $(cat "$INSTALL_DIR/VERSION" 2>/dev/null || echo 'sürüm bilgisi yok')"
elif [ -d "$INSTALL_DIR/.git" ]; then
    info "Mevcut kurulum bulundu. Güncellemeler alınıyor..."
    cd "$INSTALL_DIR"
    # Always point origin at the configured repository (older installs may track another fork)
    git remote set-url origin "$REPO_URL" 2>/dev/null || true

    # Keep local modifications instead of silently discarding them with reset --hard
    if [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
        BACKUP_PATCH="/root/signap-local-changes-$(date +%Y%m%d-%H%M%S).patch"
        git diff HEAD > "$BACKUP_PATCH" || true
        warn "Kurulumdaki yerel değişiklikler yedeklendi: $BACKUP_PATCH"
    fi

    if git fetch --depth 1 origin "$REPO_BRANCH"; then
        git reset --hard FETCH_HEAD
        success "Kod güncellendi: ${REPO_SLUG}@${REPO_BRANCH} ($(git rev-parse --short HEAD))"
    else
        warn "Depodan güncelleme alınamadı (${REPO_SLUG}@${REPO_BRANCH}); mevcut kod ile devam ediliyor ($(git rev-parse --short HEAD))."
    fi
else
    # If directory exists but no .git, backup and re-clone
    if [ -d "$INSTALL_DIR" ]; then
        warn "Mevcut dizin bulundu, yedekleniyor: ${INSTALL_DIR}.bak"
        rm -rf "${INSTALL_DIR}.bak"
        mv "$INSTALL_DIR" "${INSTALL_DIR}.bak"
    fi
    mkdir -p "$INSTALL_DIR"
    info "GitHub deposu klonlanıyor..."
    if ! git clone --depth 1 --branch "$REPO_BRANCH" "$REPO_URL" "$INSTALL_DIR"; then
        fatal "GitHub deposu klonlanamadı (${REPO_SLUG}@${REPO_BRANCH})!\nEğer depo özel (Private) ise, kurulum komutunu token ile çalıştırabilirsiniz:\n  GITHUB_TOKEN=your_token curl -s -H \"Authorization: token \$GITHUB_TOKEN\" https://raw.githubusercontent.com/${REPO_SLUG}/${REPO_BRANCH}/install.sh | sudo -E bash -\nVeya GitHub repository ayarlarından (Settings > General > Danger Zone) depoyu 'Public' yapabilirsiniz."
    fi
fi

cd "$INSTALL_DIR"

# ------------------------------------------------------------------------------
# 3. Verify Bundled Kamu SM Libraries
# ------------------------------------------------------------------------------
info "Yerleşik TÜBİTAK Kamu SM kütüphaneleri kontrol ediliyor..."
KAMUSM_JAR="$INSTALL_DIR/integrity_verifier/kamusm/lib/tss-client-console-2.0.2.jar"
TIMESTAMPER_JAR="$INSTALL_DIR/integrity_verifier/kamusm/automatic_timestamper.jar"

if [ -f "$KAMUSM_JAR" ]; then
    success "TÜBİTAK Kamu SM tss-client-console kütüphanesi yerleşik olarak doğrulandı: $(basename "$KAMUSM_JAR")"
else
    warn "Kamu SM kütüphanesi bundle klasöründe bulunamadı: $KAMUSM_JAR"
fi

if [ -f "$TIMESTAMPER_JAR" ]; then
    success "TÜBİTAK Kamu SM automatic_timestamper kütüphanesi yerleşik olarak doğrulandı: $(basename "$TIMESTAMPER_JAR")"
fi

# ------------------------------------------------------------------------------
# 4. Generate TLS Certificates (if not present)
# ------------------------------------------------------------------------------
CERTS_DIR="$INSTALL_DIR/integrity_verifier/certs"
mkdir -p "$CERTS_DIR"

if [ ! -f "$CERTS_DIR/cert.pem" ] || [ ! -f "$CERTS_DIR/key.pem" ]; then
    info "HTTPS bağlantısı için 2048-bit RSA kendinden imzalı TLS sertifikaları üretiliyor..."
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "$CERTS_DIR/key.pem" \
        -out "$CERTS_DIR/cert.pem" \
        -days 3650 \
        -subj "/C=TR/ST=Ankara/L=Cankaya/O=SignaP Security/CN=signap.local" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" &>/dev/null
    chmod 600 "$CERTS_DIR/key.pem"
    chmod 644 "$CERTS_DIR/cert.pem"
    success "TLS sertifikaları üretildi ($CERTS_DIR)."
else
    success "Mevcut TLS sertifikaları korundu."
fi

# ------------------------------------------------------------------------------
# 5. Initialize Runtime Data Directories
# ------------------------------------------------------------------------------
mkdir -p "$INSTALL_DIR/integrity_verifier/data/proxy"
mkdir -p "$INSTALL_DIR/integrity_verifier/data/kamusm"
mkdir -p "$INSTALL_DIR/integrity_verifier/data/auth"
mkdir -p "$INSTALL_DIR/integrity_verifier/data/epochs"
mkdir -p "$INSTALL_DIR/integrity_verifier/data/windows"

# Set permissions
chmod -R u=rwX,go=rX "$INSTALL_DIR"
# Seal private key, listener tokens, user hashes and the TLS key are readable by the service user only
chmod -R go= "$INSTALL_DIR/integrity_verifier/data"
chmod 600 "$CERTS_DIR/key.pem"

# ------------------------------------------------------------------------------
# 6. Configure & Enable Systemd Service
# ------------------------------------------------------------------------------
info "Systemd servis dosyası oluşturuluyor (/etc/systemd/system/${SERVICE_NAME}.service)..."

cat << EOF > /etc/systemd/system/${SERVICE_NAME}.service
[Unit]
Description=SignaP - Enterprise Log Integrity & Verification Platform
Documentation=https://github.com/${REPO_SLUG}
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}/integrity_verifier
Environment="PYTHONPATH=${INSTALL_DIR}"
Environment="PYTHONUNBUFFERED=1"
ExecStart=/usr/bin/python3 ${INSTALL_DIR}/integrity_verifier/run_server.py
Restart=always
RestartSec=5s
LimitNOFILE=65536

# Security Hardening
PrivateTmp=true
ProtectSystem=full
ProtectHome=read-only
ReadWritePaths=${INSTALL_DIR}/integrity_verifier/data

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}.service"
if systemctl is-enabled --quiet "${SERVICE_NAME}.service"; then
    success "${SERVICE_NAME} servisi sistem açılışında (startup / boot) otomatik başlayacak şekilde etkinleştirildi (systemctl enable)."
fi
info "${SERVICE_NAME} servisi başlatılıyor..."
systemctl restart "${SERVICE_NAME}.service"

# Brief sleep to allow server bind
sleep 2

if systemctl is-active --quiet "${SERVICE_NAME}.service"; then
    success "${SERVICE_NAME} servisi aktif ve çalışıyor!"
else
    warn "Servis henüz tam başlamamış olabilir. Durumu kontrol etmek için: journalctl -u ${SERVICE_NAME} -n 50"
fi

# ------------------------------------------------------------------------------
# 7. Summary & Next Steps
# ------------------------------------------------------------------------------
PRIMARY_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "127.0.0.1")

echo ""
echo -e "${GREEN}${BOLD}========================================================================${NC}"
echo -e "${GREEN}${BOLD}           SignaP Platformu Kurulumu Başarıyla Tamamlandı!              ${NC}"
echo -e "${GREEN}${BOLD}========================================================================${NC}"
echo ""
echo -e "  ${BOLD}🌐 Web Arayüzü:${NC}         https://${PRIMARY_IP}:${APP_PORT}"
echo -e "  ${BOLD}🔒 Yerel Erişim:${NC}        https://localhost:${APP_PORT}"
echo -e "  ${BOLD}👤 Varsayılan Yönetici:${NC} admin"
echo -e "  ${BOLD}🔑 Varsayılan Parola:${NC}   Admin123!"
echo ""
echo -e "  ${BOLD}📦 Kamu SM Durumu:${NC}      Yerleşik TÜBİTAK UEKAE kütüphaneleri hazır"
echo -e "  ${BOLD}⚙️ Servis Yönetimi:${NC}"
echo -e "     • Durum kontrolü:    systemctl status ${SERVICE_NAME}"
echo -e "     • Log takibi:        journalctl -u ${SERVICE_NAME} -f"
echo -e "     • Yeniden başlatma:  systemctl restart ${SERVICE_NAME}"
echo ""
echo -e "  ${YELLOW}Not:${NC} Tarayıcınızda açarken kendinden imzalı SSL sertifikası uyarısını"
echo -e "       onaylayarak giriş yapabilirsiniz."
echo -e "${GREEN}${BOLD}========================================================================${NC}"
echo ""
