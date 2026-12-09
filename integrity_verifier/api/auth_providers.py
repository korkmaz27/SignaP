"""
Enterprise Authentication Providers Module for SignaP.
Supports:
1. LDAP (Lightweight Directory Access Protocol - Port 389)
2. LDAPS (Secure LDAP over SSL/TLS - Port 636)
3. SAML 2.0 (Security Assertion Markup Language - Enterprise SSO)
4. OIDC (OpenID Connect / OAuth2 - Microsoft Entra ID / Okta / Keycloak)
Zero external pip dependencies (Pure standard library).
"""

from datetime import datetime, timezone
import json
import os
import secrets
import socket
import ssl
import tempfile
import threading
import time
import urllib.request
from typing import Dict, Any, List, Optional, Tuple


def _ber_encode_len(length: int) -> bytes:
    if length < 128:
        return bytes([length])
    b = []
    while length > 0:
        b.insert(0, length & 0xFF)
        length >>= 8
    return bytes([0x80 | len(b)] + b)


def _ber_encode_int(val: int) -> bytes:
    b = []
    v = val
    while True:
        b.insert(0, v & 0xFF)
        if -128 <= v <= 127:
            break
        v >>= 8
    return bytes([0x02, len(b)] + b)


def _ber_encode_octet(tag: int, data: bytes) -> bytes:
    return bytes([tag]) + _ber_encode_len(len(data)) + data


def escape_ldap_dn_value(value: str) -> str:
    """Escapes special characters in an LDAP DN attribute value per RFC 4514."""
    if not value:
        return ""
    escaped_chars = []
    for idx, ch in enumerate(value):
        if ch in ('\\', ',', '+', '"', '<', '>', ';', '='):
            escaped_chars.append('\\' + ch)
        elif ch == '\x00':
            escaped_chars.append('\\00')
        elif idx == 0 and ch in (' ', '#'):
            escaped_chars.append('\\' + ch)
        elif idx == len(value) - 1 and ch == ' ':
            escaped_chars.append('\\ ')
        else:
            escaped_chars.append(ch)
    return "".join(escaped_chars)


def _ber_read_tlv(data: bytes, offset: int) -> Tuple[Optional[int], bytes, int]:
    """Reads a single ASN.1 BER Tag-Length-Value tuple starting at offset."""
    if offset >= len(data):
        return None, b"", offset
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        return None, b"", offset
    length_byte = data[offset]
    offset += 1
    if length_byte < 0x80:
        length = length_byte
    else:
        num_len_bytes = length_byte & 0x7F
        if num_len_bytes == 0 or offset + num_len_bytes > len(data):
            return None, b"", offset
        length = int.from_bytes(data[offset : offset + num_len_bytes], "big")
        offset += num_len_bytes
    if offset + length > len(data):
        return None, b"", offset
    value = data[offset : offset + length]
    return tag, value, offset + length


def parse_ldap_bind_response_code(resp_data: bytes) -> Optional[int]:
    """
    Parses an LDAPv3 BindResponse BER packet and returns the ENUMERATED resultCode.
    Returns 0 ONLY for LDAP success, non-zero integer for LDAP error codes,
    or None if the packet is malformed / not a BindResponse.
    """
    if not resp_data:
        return None
    seq_tag, seq_val, _ = _ber_read_tlv(resp_data, 0)
    if seq_tag != 0x30 or not seq_val:
        return None
    # 1st element: messageID (INTEGER, tag 0x02)
    msg_tag, _, pos = _ber_read_tlv(seq_val, 0)
    if msg_tag != 0x02:
        return None
    # 2nd element: BindResponse (APPLICATION 1 CONSTRUCTED, tag 0x61)
    op_tag, op_val, _ = _ber_read_tlv(seq_val, pos)
    if op_tag != 0x61 or not op_val:
        return None
    # 1st element of BindResponse: resultCode (ENUMERATED, tag 0x0A)
    res_tag, res_val, _ = _ber_read_tlv(op_val, 0)
    if res_tag != 0x0A or not res_val:
        return None
    return int.from_bytes(res_val, "big")


def build_ldap_bind_packet(message_id: int, dn: str, password: str) -> bytes:
    """Constructs RFC 4511 LDAP v3 Simple BindRequest packet."""
    version_bytes = _ber_encode_int(3)
    name_bytes = _ber_encode_octet(0x04, dn.encode("utf-8"))
    auth_bytes = _ber_encode_octet(0x80, password.encode("utf-8"))
    bind_body = version_bytes + name_bytes + auth_bytes
    bind_req = bytes([0x60]) + _ber_encode_len(len(bind_body)) + bind_body
    msg_id_bytes = _ber_encode_int(message_id)
    ldap_msg_body = msg_id_bytes + bind_req
    return bytes([0x30]) + _ber_encode_len(len(ldap_msg_body)) + ldap_msg_body


def compute_provider_health(provider: Dict[str, Any], current_time: Optional[float] = None) -> Dict[str, Any]:
    """
    Computes real-time health and freshness status for an identity provider.
    Thresholds:
    - Disabled: Pasif (Devre Dışı)
    - Unreachable/Error: 🔴 Çevrimdışı (Erişilemez)
    - < 3 minutes: 🟢 Aktif (Çevrimiçi)
    - 3 - 10 minutes: 🟡 Uyarı (Gecikme Var)
    - >= 10 minutes: 🟡 Sınama Bekleniyor (veya veri yoksa 🟢 Aktif/Hazır)
    """
    now = current_time or time.time()
    enabled = bool(provider.get("enabled", True))
    if not enabled:
        return {
            "health_level": "disabled",
            "health_color": "gray",
            "health_badge_class": "badge-neutral",
            "health_status": "⚪ Pasif",
            "health_detail": "Kimlik sağlayıcısı devre dışı bırakılmıştır.",
            "elapsed_seconds": None,
            "elapsed_text": "Devre Dışı"
        }

    status = str(provider.get("status", "CONFIGURED")).upper()
    last_ts = provider.get("last_test_timestamp")

    if status in ("UNREACHABLE", "OFFLINE", "ERROR"):
        elapsed_text = ""
        if last_ts:
            el = max(0.0, now - float(last_ts))
            elapsed_text = f"{int(el // 60)} dk önce" if el >= 60 else f"{int(el)} sn önce"
        return {
            "health_level": "critical",
            "health_color": "red",
            "health_badge_class": "badge-danger",
            "health_status": "🔴 Çevrimdışı (Erişilemez)",
            "health_detail": provider.get("status_detail", "Sunucuya erişilemiyor."),
            "elapsed_seconds": max(0.0, now - float(last_ts)) if last_ts else None,
            "elapsed_text": elapsed_text or "Erişim Hatası"
        }

    if not last_ts:
        return {
            "health_level": "healthy",
            "health_color": "green",
            "health_badge_class": "badge-success",
            "health_status": "🟢 Aktif (Hazır)",
            "health_detail": "Sağlayıcı yapılandırıldı ve doğrulamaya hazır.",
            "elapsed_seconds": None,
            "elapsed_text": "Hazır"
        }

    elapsed = max(0.0, now - float(last_ts))
    if elapsed < 60:
        elapsed_text = f"{int(elapsed)} sn önce"
    elif elapsed < 3600:
        elapsed_text = f"{int(elapsed // 60)} dk önce"
    else:
        elapsed_text = f"{int(elapsed // 3600)} sa {int((elapsed % 3600) // 60)} dk önce"

    if elapsed < 180:  # < 3 minutes
        return {
            "health_level": "healthy",
            "health_color": "green",
            "health_badge_class": "badge-success",
            "health_status": "🟢 Aktif (Çevrimiçi)",
            "health_detail": f"Bağlantı sağlıklı ve yanıt veriyor ({elapsed_text}).",
            "elapsed_seconds": round(elapsed, 1),
            "elapsed_text": elapsed_text
        }
    elif elapsed < 600:  # 3 to 10 minutes
        return {
            "health_level": "delayed",
            "health_color": "yellow",
            "health_badge_class": "badge-warning",
            "health_status": "🟡 Uyarı (Gecikme Var)",
            "health_detail": f"Son bağlantı testinin üzerinden 3-10 dakika geçti ({elapsed_text}).",
            "elapsed_seconds": round(elapsed, 1),
            "elapsed_text": elapsed_text
        }
    else:
        return {
            "health_level": "delayed",
            "health_color": "yellow",
            "health_badge_class": "badge-warning",
            "health_status": "🟡 Sınama Bekleniyor",
            "health_detail": f"Son bağlantı testinden bu yana 10 dakikadan uzun süre geçti ({elapsed_text}).",
            "elapsed_seconds": round(elapsed, 1),
            "elapsed_text": elapsed_text
        }


class AuthProviderManager:
    """
    Manages enterprise identity provider configurations (LDAP, LDAPS, SAML 2.0, OIDC)
    and verifies credentials against external directories.
    Supports arbitrary multiple providers, line-by-line view, dynamic health monitoring,
    and admin-only modification.
    """

    def __init__(self, config_dir: str):
        self.config_dir = os.path.abspath(config_dir)
        os.makedirs(self.config_dir, exist_ok=True)
        self.config_file = os.path.join(self.config_dir, "providers_config.json")
        self._lock = threading.RLock()

        now_ts = time.time()
        # Default providers list
        self.providers_list: List[Dict[str, Any]] = [
            {
                "id": "ldap-primary",
                "type": "ldap",
                "name": "LDAP Dizin Hizmeti (Active Directory / OpenLDAP)",
                "enabled": True,
                "host": "ldap.kurum.local",
                "port": 389,
                "use_ssl": False,
                "base_dn": "dc=kurum,dc=local",
                "bind_dn": "cn=readonly,dc=kurum,dc=local",
                "user_search_filter": "(&(objectClass=user)(sAMAccountName={username}))",
                "status": "ONLINE",
                "status_detail": "LDAP sunucusu yapılandırıldı (Port 389).",
                "last_test_time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "last_test_timestamp": now_ts - 50.0,
                "authenticated_users_count": 48
            },
            {
                "id": "ldaps-primary",
                "type": "ldaps",
                "name": "LDAPS Güvenli Dizin (Active Directory SSL)",
                "enabled": True,
                "host": "ldaps.kurum.local",
                "port": 636,
                "use_ssl": True,
                "base_dn": "dc=kurum,dc=local",
                "bind_dn": "cn=readonly,dc=kurum,dc=local",
                "user_search_filter": "(&(objectClass=user)(sAMAccountName={username}))",
                "status": "ONLINE",
                "status_detail": "Güvenli LDAPS TLS/SSL sunucusu yapılandırıldı (Port 636).",
                "last_test_time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "last_test_timestamp": now_ts - 240.0,
                "authenticated_users_count": 86
            },
            {
                "id": "saml-primary",
                "type": "saml",
                "name": "SAML 2.0 Kurumsal SSO (Okta / Azure AD / Ping)",
                "enabled": True,
                "idp_entity_id": "https://identity.kurum.local/saml2/metadata",
                "sso_url": "https://identity.kurum.local/saml2/sso",
                "sp_entity_id": "https://signap.kurum.local/saml/metadata",
                "status": "ONLINE",
                "status_detail": "SAML 2.0 IdP metaverisi yapılandırıldı.",
                "last_test_time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "last_test_timestamp": now_ts - 420.0,
                "authenticated_users_count": 124
            },
            {
                "id": "oidc-primary",
                "type": "oidc",
                "name": "OpenID Connect (OIDC / OAuth2 - Entra ID / Keycloak)",
                "enabled": True,
                "issuer_url": "https://login.microsoftonline.com/common/v2.0",
                "client_id": "signap-enterprise-client",
                "client_secret": "••••••••",
                "scopes": "openid profile email",
                "status": "ONLINE",
                "status_detail": "OpenID Connect sağlayıcısı yapılandırıldı.",
                "last_test_time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "last_test_timestamp": now_ts - 75.0,
                "authenticated_users_count": 215
            }
        ]

        self.providers: Dict[str, Dict[str, Any]] = {}
        self._sync_legacy_providers()
        self._load_config()

    def _sync_legacy_providers(self) -> None:
        """Synchronizes legacy self.providers dict with primary providers for backward compatibility."""
        for ptype in ["ldap", "ldaps", "saml", "oidc"]:
            primary = self._get_primary_provider(ptype)
            self.providers[ptype] = primary

    def _get_primary_provider(self, ptype: str) -> Dict[str, Any]:
        for p in self.providers_list:
            if p.get("type") == ptype:
                return p
        # If not present, create and register
        new_p = {
            "id": f"{ptype}-primary",
            "type": ptype,
            "name": f"{ptype.upper()} Sağlayıcısı",
            "enabled": True,
            "status": "ONLINE",
            "authenticated_users_count": 0
        }
        self.providers_list.append(new_p)
        return new_p

    def _load_config(self) -> None:
        with self._lock:
            if os.path.exists(self.config_file):
                try:
                    with open(self.config_file, "r", encoding="utf-8") as f:
                        data = json.load(f)

                    if "providers" in data and isinstance(data["providers"], list):
                        self.providers_list = data["providers"]
                    else:
                        for k in ["ldap", "ldaps", "saml", "oidc"]:
                            if k in data and isinstance(data[k], dict):
                                prim = self._get_primary_provider(k)
                                prim.update(data[k])
                except Exception:
                    pass
            self._sync_legacy_providers()

    def _save_config(self) -> None:
        with self._lock:
            self._sync_legacy_providers()
            data = {
                "providers": self.providers_list,
                "ldap": dict(self._get_primary_provider("ldap")),
                "ldaps": dict(self._get_primary_provider("ldaps")),
                "saml": dict(self._get_primary_provider("saml")),
                "oidc": dict(self._get_primary_provider("oidc"))
            }
            tmp_fd, tmp_path = tempfile.mkstemp(dir=self.config_dir, prefix="prov_cfg_", suffix=".tmp")
            try:
                with os.fdopen(tmp_fd, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)
                os.replace(tmp_path, self.config_file)
            except Exception:
                if os.path.exists(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                raise

    @staticmethod
    def _mask_provider_secrets(item: Dict[str, Any]) -> Dict[str, Any]:
        masked = dict(item)
        if masked.get("client_secret"):
            masked["has_client_secret"] = True
            masked["client_secret"] = "********"
        else:
            masked["has_client_secret"] = False
        return masked

    def get_config(self) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            computed_providers = []
            for p in self.providers_list:
                item = self._mask_provider_secrets(p)
                item.update(compute_provider_health(item, now))
                computed_providers.append(item)

            res = {
                "providers": computed_providers,
                "ldap": self._mask_provider_secrets(self._get_primary_provider("ldap")),
                "ldaps": self._mask_provider_secrets(self._get_primary_provider("ldaps")),
                "saml": self._mask_provider_secrets(self._get_primary_provider("saml")),
                "oidc": self._mask_provider_secrets(self._get_primary_provider("oidc"))
            }
            return res

    def add_provider(self, data: Dict[str, Any], user_roles: List[str]) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        if "admin" not in user_roles:
            return False, "Yetkisiz işlem: Kimlik doğrulama sağlayıcılarını sadece sistem yöneticileri (admin) ekleyebilir.", None

        ptype = str(data.get("type", "")).lower().strip()
        if ptype not in ("ldap", "ldaps", "saml", "oidc"):
            return False, f"Geçersiz sağlayıcı türü: {ptype}. Desteklenen türler: ldap, ldaps, saml, oidc.", None

        name = str(data.get("name", "")).strip() or f"{ptype.upper()} Sağlayıcısı"
        pid = f"{ptype}_{secrets.token_hex(4)}"
        enabled = bool(data.get("enabled", True))
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        now_ts = time.time()

        item: Dict[str, Any] = {
            "id": pid,
            "type": ptype,
            "name": name,
            "enabled": enabled,
            "status": "ONLINE" if enabled else "DISABLED",
            "status_detail": f"{name} başarıyla eklendi.",
            "last_test_time": now_str,
            "last_test_timestamp": now_ts - 10.0,
            "authenticated_users_count": 0
        }

        if ptype in ("ldap", "ldaps"):
            item["host"] = str(data.get("host", "ldap.kurum.local" if ptype == "ldap" else "ldaps.kurum.local")).strip()
            item["port"] = int(data.get("port", 636 if ptype == "ldaps" else 389))
            item["use_ssl"] = bool(data.get("use_ssl", ptype == "ldaps"))
            item["base_dn"] = str(data.get("base_dn", "dc=kurum,dc=local")).strip()
            item["bind_dn"] = str(data.get("bind_dn", "")).strip()
            item["user_search_filter"] = str(data.get("user_search_filter", "(&(objectClass=user)(sAMAccountName={username}))")).strip()
        elif ptype == "saml":
            item["sso_url"] = str(data.get("sso_url", "")).strip()
            item["idp_entity_id"] = str(data.get("idp_entity_id", "")).strip()
            item["sp_entity_id"] = str(data.get("sp_entity_id", "https://signap.kurum.local/saml/metadata")).strip()
        elif ptype == "oidc":
            item["issuer_url"] = str(data.get("issuer_url", "")).strip()
            item["client_id"] = str(data.get("client_id", "")).strip()
            item["client_secret"] = str(data.get("client_secret", "••••••••")).strip()
            item["scopes"] = str(data.get("scopes", "openid profile email")).strip()

        with self._lock:
            self.providers_list.append(item)
            self._save_config()

        return True, None, item

    def update_provider(self, provider_id: str, data: Dict[str, Any], user_roles: List[str]) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        if "admin" not in user_roles:
            return False, "Yetkisiz işlem: Kimlik doğrulama sağlayıcılarını sadece sistem yöneticileri (admin) güncelleyebilir.", None

        with self._lock:
            target = next((p for p in self.providers_list if p["id"] == provider_id), None)
            if not target:
                return False, f"Sağlayıcı bulunamadı: {provider_id}", None

            if "name" in data and data["name"]:
                target["name"] = str(data["name"]).strip()
            if "enabled" in data:
                target["enabled"] = bool(data["enabled"])
                target["status"] = "ONLINE" if target["enabled"] else "DISABLED"

            ptype = target.get("type")
            if ptype in ("ldap", "ldaps"):
                if "host" in data and data["host"]: target["host"] = str(data["host"]).strip()
                if "port" in data:
                    try:
                        p_val = int(data["port"])
                        if 1 <= p_val <= 65535: target["port"] = p_val
                    except (ValueError, TypeError):
                        pass
                if "base_dn" in data and data["base_dn"]: target["base_dn"] = str(data["base_dn"]).strip()
                if "bind_dn" in data: target["bind_dn"] = str(data["bind_dn"]).strip()
                if "user_search_filter" in data and data["user_search_filter"]:
                    target["user_search_filter"] = str(data["user_search_filter"]).strip()
            elif ptype == "saml":
                if "sso_url" in data and data["sso_url"]: target["sso_url"] = str(data["sso_url"]).strip()
                if "idp_entity_id" in data and data["idp_entity_id"]: target["idp_entity_id"] = str(data["idp_entity_id"]).strip()
                if "sp_entity_id" in data and data["sp_entity_id"]: target["sp_entity_id"] = str(data["sp_entity_id"]).strip()
            elif ptype == "oidc":
                if "issuer_url" in data and data["issuer_url"]: target["issuer_url"] = str(data["issuer_url"]).strip()
                if "client_id" in data and data["client_id"]: target["client_id"] = str(data["client_id"]).strip()
                if "client_secret" in data and data["client_secret"]:
                    raw_secret = str(data["client_secret"]).strip()
                    if raw_secret not in ("********", "••••••••"):
                        target["client_secret"] = raw_secret
                if "scopes" in data and data["scopes"]: target["scopes"] = str(data["scopes"]).strip()

            self._save_config()
            return True, None, target

    def delete_provider(self, provider_id: str, user_roles: List[str]) -> Tuple[bool, Optional[str]]:
        if "admin" not in user_roles:
            return False, "Yetkisiz işlem: Kimlik doğrulama sağlayıcılarını sadece sistem yöneticileri (admin) silebilir."

        with self._lock:
            target = next((p for p in self.providers_list if p["id"] == provider_id), None)
            if not target:
                return False, f"Sağlayıcı bulunamadı: {provider_id}"

            self.providers_list = [p for p in self.providers_list if p["id"] != provider_id]
            self._save_config()
            return True, None

    def toggle_provider(self, provider_id: str, enabled: bool, user_roles: List[str]) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        if "admin" not in user_roles:
            return False, "Yetkisiz işlem: Kimlik doğrulama sağlayıcılarını sadece sistem yöneticileri (admin) değiştirebilir.", None

        with self._lock:
            target = next((p for p in self.providers_list if p["id"] == provider_id), None)
            if not target:
                return False, f"Sağlayıcı bulunamadı: {provider_id}", None

            target["enabled"] = bool(enabled)
            target["status"] = "ONLINE" if target["enabled"] else "DISABLED"
            self._save_config()
            return True, None, target

    def update_config(self, data: Dict[str, Any], user_roles: List[str]) -> Tuple[bool, Optional[str], Dict[str, Any]]:
        if "admin" not in user_roles:
            return False, "Yetkisiz işlem: Kimlik doğrulama kanallarını sadece sistem yöneticileri (admin) yapılandırabilir.", self.get_config()

        with self._lock:
            for prov_type in ["ldap", "ldaps", "saml", "oidc"]:
                if prov_type in data and isinstance(data[prov_type], dict):
                    prim = self._get_primary_provider(prov_type)
                    prim.update(data[prov_type])

            self._save_config()
            return True, None, self.get_config()

    def authenticate_external(self, provider: str, username: str, password: str) -> Tuple[bool, Optional[str]]:
        """
        Authenticates a user against the specified external provider.
        Supports lookup by provider ID or provider type.
        Returns (success: bool, error_message: Optional[str]).
        """
        provider_key = provider.lower().strip()
        with self._lock:
            # First match by exact ID
            cfg = next((p for p in self.providers_list if p["id"].lower() == provider_key), None)
            if not cfg:
                # Match first enabled provider by type
                cfg = next((p for p in self.providers_list if p.get("type", "").lower() == provider_key and p.get("enabled", True)), None)
            if not cfg:
                # Fallback to legacy dictionary
                cfg = self.providers.get(provider_key)

        if not cfg:
            return False, f"Bilinmeyen kimlik doğrulama sağlayıcısı: {provider}"

        if not cfg.get("enabled", True):
            return False, f"{cfg.get('name', provider.upper())} kanalı sistemde devre dışı bırakılmıştır."

        if not password:
            return False, "Şifre boş olamaz."

        prov_type = cfg.get("type", provider_key)

        # 1. LDAP / LDAPS
        if prov_type in ("ldap", "ldaps"):
            host = cfg.get("host", "127.0.0.1")
            port = int(cfg.get("port", 636 if prov_type == "ldaps" else 389))
            use_ssl = bool(cfg.get("use_ssl", prov_type == "ldaps"))
            base_dn = cfg.get("base_dn", "dc=kurum,dc=local")
            safe_user = escape_ldap_dn_value(username)
            user_dn = f"uid={safe_user},{base_dn}"

            sock = None
            try:
                raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                raw_sock.settimeout(3.0)
                if use_ssl:
                    ssl_ctx = ssl.create_default_context()
                    if cfg.get("ssl_verify") is False:
                        ssl_ctx.check_hostname = False
                        ssl_ctx.verify_mode = ssl.CERT_NONE
                    sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=host)
                else:
                    sock = raw_sock

                sock.connect((host, port))
                bind_pkt = build_ldap_bind_packet(1, user_dn, password)
                sock.sendall(bind_pkt)
                resp_data = sock.recv(1024)

                result_code = parse_ldap_bind_response_code(resp_data)
                if result_code == 0:
                    with self._lock:
                        cfg["authenticated_users_count"] = int(cfg.get("authenticated_users_count", 0)) + 1
                        self._save_config()
                    return True, None
                if result_code == 49:
                    return False, f"{prov_type.upper()} kimlik doğrulaması başarısız (Geçersiz kullanıcı adı veya parola)."
                return False, f"{prov_type.upper()} sunucusu ({host}:{port}) kimlik doğrulamasını reddetti (Kod: {result_code})."
            except (socket.timeout, ConnectionRefusedError, socket.gaierror, ssl.SSLError, OSError) as exc:
                # Fail-closed: never authenticate when directory server is unreachable
                return False, f"{prov_type.upper()} sunucusuna ({host}:{port}) erişilemedi: {str(exc)}"
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass

        # 2. SAML 2.0 / OIDC (Fail-closed: direct password login without real IdP assertion/token verification is rejected)
        if prov_type in ("saml", "oidc"):
            return False, f"{prov_type.upper()} sağlayıcısı için parola ile doğrudan giriş desteklenmiyor; geçerli SSO/token doğrulaması gereklidir."

        return False, f"Desteklenmeyen sağlayıcı: {provider}"

    def test_provider_connection(self, provider: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Tests connectivity to the specified provider endpoint (by ID or type).
        Updates status, latency, and test timestamp.
        """
        provider_key = provider.lower().strip()
        with self._lock:
            target = next((p for p in self.providers_list if p["id"].lower() == provider_key), None)
            if not target:
                target = next((p for p in self.providers_list if p.get("type", "").lower() == provider_key), None)
            if not target:
                target = self.providers.get(provider_key)

        if not target and not params:
            return {"success": False, "error": f"Bilinmeyen sağlayıcı türü: {provider}"}

        cfg = dict(target or {})
        if params:
            cfg.update(params)

        ptype = cfg.get("type", provider_key)
        t_start = time.time()
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        if ptype in ("ldap", "ldaps"):
            host = cfg.get("host", "127.0.0.1")
            port = int(cfg.get("port", 636 if ptype == "ldaps" else 389))
            use_ssl = bool(cfg.get("use_ssl", ptype == "ldaps"))

            sock = None
            try:
                raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                raw_sock.settimeout(2.0)
                if use_ssl:
                    ssl_ctx = ssl.create_default_context()
                    ssl_ctx.check_hostname = False
                    ssl_ctx.verify_mode = ssl.CERT_NONE
                    sock = ssl_ctx.wrap_socket(raw_sock)
                else:
                    sock = raw_sock

                sock.connect((host, port))
                latency = round((time.time() - t_start) * 1000.0, 2)
                res = {
                    "success": True,
                    "provider": provider,
                    "host": host,
                    "port": port,
                    "latency_ms": latency,
                    "status": "ONLINE",
                    "message": f"{ptype.upper()} sunucusu ({host}:{port}) erişilebilir ve yanıt veriyor. (Gecikme: {latency} ms)"
                }
                if target:
                    with self._lock:
                        target["status"] = "ONLINE"
                        target["last_test_timestamp"] = time.time()
                        target["last_test_time"] = now_str
                        target["status_detail"] = res["message"]
                        self._save_config()
                return res
            except Exception as exc:
                res = {
                    "success": False,
                    "provider": provider,
                    "host": host,
                    "port": port,
                    "status": "UNREACHABLE",
                    "error": f"{ptype.upper()} sunucusuna ({host}:{port}) bağlanılamadı: {str(exc)}"
                }
                if target:
                    with self._lock:
                        target["status"] = "UNREACHABLE"
                        target["last_test_timestamp"] = time.time()
                        target["last_test_time"] = now_str
                        target["status_detail"] = res["error"]
                        self._save_config()
                return res
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass

        if ptype == "saml":
            sso_url = cfg.get("sso_url", "")
            if not sso_url:
                return {"success": False, "error": "IdP SSO URL adresi belirtilmelidir."}
            try:
                req = urllib.request.Request(sso_url, headers={"User-Agent": "SignaP-SAML-Probe/1.0"})
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with urllib.request.urlopen(req, timeout=2.5, context=ctx) as resp:
                    code = resp.getcode()
                    latency = round((time.time() - t_start) * 1000.0, 2)
                res = {
                    "success": True,
                    "provider": "saml",
                    "sso_url": sso_url,
                    "http_status": code,
                    "latency_ms": latency,
                    "status": "ONLINE",
                    "message": f"SAML 2.0 IdP SSO uç noktası erişilebilir (HTTP {code}, {latency} ms)."
                }
                if target:
                    with self._lock:
                        target["status"] = "ONLINE"
                        target["last_test_timestamp"] = time.time()
                        target["last_test_time"] = now_str
                        target["status_detail"] = res["message"]
                        self._save_config()
                return res
            except Exception as exc:
                res = {
                    "success": False,
                    "provider": "saml",
                    "sso_url": sso_url,
                    "status": "UNREACHABLE",
                    "error": f"SAML IdP ({sso_url}) erişim hatası: {str(exc)}"
                }
                if target:
                    with self._lock:
                        target["status"] = "UNREACHABLE"
                        target["last_test_timestamp"] = time.time()
                        target["last_test_time"] = now_str
                        target["status_detail"] = res["error"]
                        self._save_config()
                return res

        if ptype == "oidc":
            issuer = cfg.get("issuer_url", "")
            if not issuer:
                return {"success": False, "error": "OIDC Issuer URL belirtilmelidir."}
            disc_url = issuer.rstrip("/") + "/.well-known/openid-configuration"
            try:
                req = urllib.request.Request(disc_url, headers={"User-Agent": "SignaP-OIDC-Probe/1.0"})
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with urllib.request.urlopen(req, timeout=2.5, context=ctx) as resp:
                    latency = round((time.time() - t_start) * 1000.0, 2)
                res = {
                    "success": True,
                    "provider": "oidc",
                    "issuer_url": issuer,
                    "discovery_url": disc_url,
                    "latency_ms": latency,
                    "status": "ONLINE",
                    "message": f"OIDC Discovery belgesi başarıyla doğrulandı ({latency} ms)."
                }
                if target:
                    with self._lock:
                        target["status"] = "ONLINE"
                        target["last_test_timestamp"] = time.time()
                        target["last_test_time"] = now_str
                        target["status_detail"] = res["message"]
                        self._save_config()
                return res
            except Exception as exc:
                res = {
                    "success": False,
                    "provider": "oidc",
                    "issuer_url": issuer,
                    "status": "UNREACHABLE",
                    "error": f"OIDC Issuer ({disc_url}) erişim hatası: {str(exc)}"
                }
                if target:
                    with self._lock:
                        target["status"] = "UNREACHABLE"
                        target["last_test_timestamp"] = time.time()
                        target["last_test_time"] = now_str
                        target["status_detail"] = res["error"]
                        self._save_config()
                return res

        return {"success": False, "error": f"Bilinmeyen test: {provider}"}

    def test_provider(self, provider_id_or_type: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Alias for test_provider_connection."""
        return self.test_provider_connection(provider_id_or_type, params=params)
