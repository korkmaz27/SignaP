"""
Authentication and Authorization (RBAC) Module.
Implements:
- Local user management (default mode, zero external SSO dependency).
- Secure password hashing with PBKDF2-HMAC-SHA256 and brute-force account lockout.
- Configurable auth parameters (max failed attempts, PBKDF2 iterations, session duration).
- User editing, password reset, and deletion with last-admin protection.
- Platform RBAC for data stream content visibility filtering.
- Optional Elastic user mapping mode and risk governance notices.
- Event content redaction for unauthorized viewers.
- Automated Syslog forwarding for authentication security events.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
import fnmatch
import hashlib
import json
import os
import secrets
import tempfile
import time
from typing import Dict, Any, List, Optional, Set, Tuple

from integrity_verifier.api.auth_providers import AuthProviderManager


AUTH_RISK_NOTICE = None


@dataclass
class User:
    username: str
    password_hash: str
    salt: str
    roles: List[str] = field(default_factory=list)
    is_locked: bool = False
    failed_login_attempts: int = 0
    elastic_user_mapping: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    iterations: int = 100_000
    auth_provider: str = "local"  # "local", "ldap", "ldaps", "saml", "oidc"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "User":
        data = dict(d)
        if "auth_provider" not in data:
            data["auth_provider"] = "local"
        return cls(**data)



@dataclass
class Role:
    name: str
    allowed_sources: List[str]  # e.g. ["*"] or ["audit-*", "syslog"]

    def allows_source(self, source: str) -> bool:
        for pattern in self.allowed_sources:
            if fnmatch.fnmatch(source, pattern):
                return True
        return False


DEFAULT_ROLES = {
    "admin": Role(name="admin", allowed_sources=["*"]),
    "auditor": Role(name="auditor", allowed_sources=["*"]),
    "analyst": Role(name="analyst", allowed_sources=["audit-*", "app-*"]),
    "restricted": Role(name="restricted", allowed_sources=[]) # Can verify, but cannot view contents
}


class AuthManager:
    def __init__(
        self,
        storage_dir: str,
        elastic_mapping_enabled: bool = False,
        syslog_forwarder: Optional[Any] = None
    ):
        self.storage_dir = os.path.abspath(storage_dir)
        os.makedirs(self.storage_dir, exist_ok=True)
        self.users_file = os.path.join(self.storage_dir, "users.json")
        self.config_file = os.path.join(self.storage_dir, "auth_config.json")
        self.syslog = syslog_forwarder

        # Configurable Auth Settings
        self.elastic_mapping_enabled = elastic_mapping_enabled
        self.max_failed_attempts: int = 5
        self.pbkdf2_iterations: int = 100_000
        self.session_duration_hours: int = 24
        self.min_password_length: int = 6

        self.users: Dict[str, User] = {}
        self.roles: Dict[str, Role] = dict(DEFAULT_ROLES)
        self.active_sessions: Dict[str, Dict[str, Any]] = {} # token -> {username, expires_at}
        self.auth_providers = AuthProviderManager(self.storage_dir)

        self._load_config()
        self._load_users()
        self._ensure_default_users()

    def _load_config(self) -> None:
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                    if "elastic_mapping_enabled" in cfg:
                        self.elastic_mapping_enabled = bool(cfg["elastic_mapping_enabled"])
                    if "max_failed_attempts" in cfg:
                        self.max_failed_attempts = max(1, int(cfg["max_failed_attempts"]))
                    if "pbkdf2_iterations" in cfg:
                        self.pbkdf2_iterations = max(1000, int(cfg["pbkdf2_iterations"]))
                    if "session_duration_hours" in cfg:
                        self.session_duration_hours = max(1, int(cfg["session_duration_hours"]))
                    if "min_password_length" in cfg:
                        self.min_password_length = max(4, int(cfg["min_password_length"]))
            except Exception:
                pass

    def _save_config(self) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.storage_dir, prefix=".tmp_auth_cfg_")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            cfg = {
                "elastic_mapping_enabled": self.elastic_mapping_enabled,
                "max_failed_attempts": self.max_failed_attempts,
                "pbkdf2_iterations": self.pbkdf2_iterations,
                "session_duration_hours": self.session_duration_hours,
                "min_password_length": self.min_password_length
            }
            json.dump(cfg, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.config_file)

    def update_auth_settings(self, data: Dict[str, Any]) -> Dict[str, Any]:
        if "elastic_mapping_enabled" in data:
            self.elastic_mapping_enabled = bool(data["elastic_mapping_enabled"])
        if "max_failed_attempts" in data:
            self.max_failed_attempts = max(1, int(data["max_failed_attempts"]))
        if "pbkdf2_iterations" in data:
            self.pbkdf2_iterations = max(1000, int(data["pbkdf2_iterations"]))
        if "session_duration_hours" in data:
            self.session_duration_hours = max(1, int(data["session_duration_hours"]))
        if "min_password_length" in data:
            self.min_password_length = max(4, int(data["min_password_length"]))
        self._save_config()
        return self.get_auth_status()

    def _hash_password(self, password: str, salt: bytes, iterations: Optional[int] = None) -> str:
        iters = iterations or self.pbkdf2_iterations
        h = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        return h.hex()

    def _load_users(self) -> None:
        if os.path.exists(self.users_file):
            try:
                with open(self.users_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for u_dict in data:
                        u = User.from_dict(u_dict)
                        self.users[u.username] = u
            except Exception:
                pass

    def _save_users(self) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.storage_dir, prefix=".tmp_users_")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump([u.to_dict() for u in self.users.values()], f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.users_file)

    def _ensure_default_users(self) -> None:
        if not self.users:
            self.create_user("admin", "Admin123!", roles=["admin"])
            self.create_user("auditor", "Auditor123!", roles=["auditor"])
            self.create_user("restricted_user", "Restricted123!", roles=["restricted"])

    def create_user(
        self,
        username: str,
        password: Optional[str] = None,
        roles: Optional[List[str]] = None,
        elastic_user: Optional[str] = None,
        client_ip: str = "127.0.0.1",
        auth_provider: str = "local"
    ) -> User:
        auth_provider = (auth_provider or "local").lower().strip()
        if auth_provider == "local":
            if not password or len(password) < self.min_password_length:
                raise ValueError(f"Yerel kullanıcı için parola en az {self.min_password_length} karakter olmalıdır.")
            salt = secrets.token_bytes(16)
            pw_hash = self._hash_password(password, salt)
            salt_hex = salt.hex()
        else:
            # External provider (LDAP, LDAPS, SAML, OIDC) - password verified against IdP
            salt_hex = ""
            pw_hash = f"EXTERNAL_IDP_{auth_provider.upper()}"

        user = User(
            username=username,
            password_hash=pw_hash,
            salt=salt_hex,
            roles=roles or ["analyst"],
            elastic_user_mapping=elastic_user,
            auth_provider=auth_provider
        )
        self.users[username] = user
        self._save_users()
        if self.syslog:
            self.syslog.send_event(
                "USER_CREATED",
                username,
                client_ip,
                f"Yeni kullanıcı oluşturuldu ({auth_provider.upper()}, Roller: {','.join(user.roles)})",
                severity="NOTICE"
            )
        return user

    def update_user(
        self,
        username: str,
        roles: Optional[List[str]] = None,
        elastic_user: Optional[str] = None,
        new_password: Optional[str] = None,
        client_ip: str = "127.0.0.1",
        auth_provider: Optional[str] = None
    ) -> Tuple[bool, Optional[str]]:
        user = self.users.get(username)
        if not user:
            return False, "Kullanıcı bulunamadı"

        # Prevent demoting the last admin
        if roles is not None and "admin" not in roles and "admin" in user.roles:
            admin_count = sum(1 for u in self.users.values() if "admin" in u.roles and u.username != username)
            if admin_count == 0:
                return False, "Sistemde en az bir yönetici (admin) rolüne sahip kullanıcı kalmalıdır."

        if auth_provider:
            user.auth_provider = auth_provider.lower().strip()

        if roles is not None:
            user.roles = roles
        if elastic_user is not None:
            user.elastic_user_mapping = elastic_user.strip() if elastic_user.strip() else None

        if new_password and user.auth_provider == "local":
            if len(new_password) < self.min_password_length:
                return False, f"Yeni parola en az {self.min_password_length} karakter olmalıdır"
            new_salt = secrets.token_bytes(16)
            user.salt = new_salt.hex()
            user.password_hash = self._hash_password(new_password, new_salt)

        self._save_users()
        if self.syslog:
            self.syslog.send_event(
                "USER_UPDATED",
                username,
                client_ip,
                f"Kullanıcı ayarları güncellendi (Roller: {','.join(user.roles)}, Kanal: {user.auth_provider})",
                severity="NOTICE"
            )
        return True, None

    def delete_user(self, username: str, actor_username: Optional[str] = None, client_ip: str = "127.0.0.1") -> Tuple[bool, Optional[str]]:
        if actor_username and username == actor_username:
            return False, "Oturum açmış olduğunuz kendi kullanıcı hesabınızı silemezsiniz."

        user = self.users.get(username)
        if not user:
            return False, "Kullanıcı bulunamadı"

        if "admin" in user.roles:
            admin_count = sum(1 for u in self.users.values() if "admin" in u.roles and u.username != username)
            if admin_count == 0:
                return False, "Sistemdeki son yönetici (admin) kullanıcısı silinemez."

        # Invalidate active sessions
        tokens_to_remove = [t for t, s in self.active_sessions.items() if s.get("username") == username]
        for t in tokens_to_remove:
            self.active_sessions.pop(t, None)

        del self.users[username]
        self._save_users()
        if self.syslog:
            self.syslog.send_event(
                "USER_DELETED",
                username,
                client_ip,
                "Kullanıcı sistemden silindi",
                severity="WARNING"
            )
        return True, None

    def authenticate(self, username: str, password: str, client_ip: str = "127.0.0.1") -> Tuple[bool, Optional[str], Optional[str]]:
        """
        Authenticates user with password and records syslog security event.
        Delegates to external provider if user.auth_provider != 'local'.
        Returns (success, session_token_or_none, error_message_or_none).
        """
        user = self.users.get(username)
        if not user:
            if self.syslog:
                self.syslog.send_event("LOGIN_FAILED", username, client_ip, "Geçersiz kullanıcı adı", severity="WARNING")
            return False, None, "Geçersiz kullanıcı adı veya parola"

        if user.is_locked:
            if self.syslog:
                self.syslog.send_event("LOGIN_FAILED", username, client_ip, "Kilitli hesaba giriş denemesi", severity="WARNING")
            return False, None, "Hesap çok sayıda hatalı deneme nedeniyle kilitlenmiştir"

        provider = getattr(user, "auth_provider", "local")

        # 1. Local Database Authentication
        if provider == "local":
            salt = bytes.fromhex(user.salt) if user.salt else b""
            user_iters = getattr(user, "iterations", 100_000)
            candidate_hash = self._hash_password(password, salt, user_iters)
            is_valid = secrets.compare_digest(candidate_hash, user.password_hash)
            auth_error = None
        else:
            # 2. External Provider (LDAP, LDAPS, SAML, OIDC)
            is_valid, auth_error = self.auth_providers.authenticate_external(provider, username, password)

        if is_valid:
            user.failed_login_attempts = 0
            if provider == "local":
                user_iters = getattr(user, "iterations", 100_000)
                if user_iters != self.pbkdf2_iterations:
                    user.iterations = self.pbkdf2_iterations
                    salt = bytes.fromhex(user.salt)
                    user.password_hash = self._hash_password(password, salt, self.pbkdf2_iterations)
            self._save_users()
            token = secrets.token_urlsafe(32)
            self.active_sessions[token] = {
                "username": username,
                "expires_at": time.time() + (self.session_duration_hours * 3600)
            }
            if self.syslog:
                self.syslog.send_event("LOGIN_SUCCESS", username, client_ip, f"Kullanıcı başarıyla oturum açtı ({provider.upper()})", severity="NOTICE")
            return True, token, None
        else:
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= self.max_failed_attempts:
                user.is_locked = True
                if self.syslog:
                    self.syslog.send_event(
                        "ACCOUNT_LOCKED",
                        username,
                        client_ip,
                        f"Hesap {self.max_failed_attempts} hatalı deneme sonrası kilitlendi ({provider.upper()})",
                        severity="CRITICAL"
                    )
            else:
                if self.syslog:
                    self.syslog.send_event(
                        "LOGIN_FAILED",
                        username,
                        client_ip,
                        f"Hatalı parola denemesi ({user.failed_login_attempts}/{self.max_failed_attempts} - {provider.upper()})",
                        severity="WARNING"
                    )
            self._save_users()
            err_msg = auth_error or "Geçersiz kullanıcı adı veya parola"
            return False, None, err_msg

    def logout(self, token: str, client_ip: str = "127.0.0.1") -> bool:
        session = self.active_sessions.pop(token, None)
        if session:
            if self.syslog:
                self.syslog.send_event("LOGOUT", session.get("username", "unknown"), client_ip, "Kullanıcı oturumu kapattı", severity="INFO")
            return True
        return False

    def change_password(self, username: str, old_password: str, new_password: str, client_ip: str = "127.0.0.1") -> Tuple[bool, Optional[str]]:
        user = self.users.get(username)
        if not user:
            return False, "Kullanıcı bulunamadı"
        if getattr(user, "auth_provider", "local") != "local":
            return False, f"Harici sağlayıcı ({user.auth_provider.upper()}) kullanıcılarının parolası platform üzerinden değiştirilemez. Merkezi kimlik sağlayıcınızı kullanın."

        salt = bytes.fromhex(user.salt)
        user_iters = getattr(user, "iterations", 100_000)
        candidate_hash = self._hash_password(old_password, salt, user_iters)
        if not secrets.compare_digest(candidate_hash, user.password_hash):
            return False, "Mevcut şifre hatalı"
        if len(new_password) < self.min_password_length:
            return False, f"Yeni şifre en az {self.min_password_length} karakter olmalıdır"
        new_salt = secrets.token_bytes(16)
        user.salt = new_salt.hex()
        user.iterations = self.pbkdf2_iterations
        user.password_hash = self._hash_password(new_password, new_salt, self.pbkdf2_iterations)
        self._save_users()
        if self.syslog:
            self.syslog.send_event("PASSWORD_CHANGED", username, client_ip, "Kullanıcı parolası güncellendi", severity="NOTICE")
        return True, None

    def list_users(self) -> List[Dict[str, Any]]:
        return [
            {
                "username": u.username,
                "roles": u.roles,
                "is_locked": u.is_locked,
                "failed_login_attempts": u.failed_login_attempts,
                "elastic_user_mapping": u.elastic_user_mapping,
                "created_at": u.created_at,
                "auth_provider": getattr(u, "auth_provider", "local")
            }
            for u in self.users.values()
        ]

    def unlock_user(self, username: str, client_ip: str = "127.0.0.1") -> bool:
        user = self.users.get(username)
        if not user:
            return False
        user.is_locked = False
        user.failed_login_attempts = 0
        self._save_users()
        if self.syslog:
            self.syslog.send_event("ACCOUNT_UNLOCKED", username, client_ip, "Hesap kilidi kaldırıldı", severity="NOTICE")
        return True

    def get_user_from_token(self, token: str) -> Optional[User]:
        session = self.active_sessions.get(token)
        if not session:
            return None
        if time.time() > session["expires_at"]:
            self.active_sessions.pop(token, None)
            return None
        return self.users.get(session["username"])

    def can_view_event_content(self, user: User, source: str) -> bool:
        """
        Determines whether the user is authorized to view event payload for source.
        If user lacks permission, verification results/counts remain visible, but raw content is redacted.
        """
        for r_name in user.roles:
            role = self.roles.get(r_name)
            if role and role.allows_source(source):
                return True
        return False

    def filter_event_content_for_user(
        self,
        user: User,
        source: str,
        events: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Filters event content based on user authorization.
        If unauthorized, strips `event.original` / payload fields while preserving integrity seq/counts.
        """
        can_view = self.can_view_event_content(user, source)
        if can_view:
            return events

        # Redact content
        redacted = []
        for ev in events:
            ev_copy = {
                "_offset": ev.get("_offset"),
                "integrity": ev.get("integrity", {}),
                "_content_redacted": True,
                "note": "İçerik görüntüleme yetkiniz bulunmamaktadır (Yalnızca sayılar ve doğrulama sonucu görünür)"
            }
            redacted.append(ev_copy)
        return redacted

    def get_auth_status(self) -> Dict[str, Any]:
        """Returns auth mode status, governance risk notice, and security parameters."""
        return {
            "elastic_mapping_enabled": self.elastic_mapping_enabled,
            "risk_notice": None,
            "max_failed_attempts": self.max_failed_attempts,
            "pbkdf2_iterations": self.pbkdf2_iterations,
            "session_duration_hours": self.session_duration_hours,
            "min_password_length": self.min_password_length,
            "hash_algorithm": "PBKDF2-HMAC-SHA256"
        }
