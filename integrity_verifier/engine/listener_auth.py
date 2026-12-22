"""
Access tokens of the Logstash listeners.

The seal only proves "this event arrived with this content"; the token proves the sender is one of the
institution's own Logstash nodes. After a rotation the previous token stays valid for a grace period so
the Logstash nodes can be updated one by one without losing events.
"""

import hmac
import secrets
import time
from typing import Any, Dict, Optional

GRACE_SECONDS = 24 * 3600
MIN_TOKEN_LENGTH = 16
TOKEN_KEYS = ("auth_token", "auth_token_prev", "auth_token_prev_until", "auth_token_created")


def generate_token() -> str:
    return secrets.token_hex(32)


def validate_token(token: str) -> Optional[str]:
    """Error text for an unusable manually entered token, None when it is fine."""
    if len(token) < MIN_TOKEN_LENGTH:
        return f"Token en az {MIN_TOKEN_LENGTH} karakter olmalı."
    if len(token) > 256 or not all(c.isascii() and (c.isalnum() or c in "-_.~+/=") for c in token):
        return "Token yalnızca harf, rakam ve - _ . ~ + / = karakterlerini içerebilir (en fazla 256 karakter)."
    return None


def given_token(headers) -> str:
    auth = headers.get("Authorization", "") or ""
    return auth[7:] if auth.startswith("Bearer ") else (headers.get("X-SignaP-Token", "") or "")


def token_ok(headers, token: str, prev: str = "", prev_until: float = 0, now: Optional[float] = None) -> bool:
    if not token:
        return True
    given = given_token(headers).encode("utf-8", "surrogateescape")
    if hmac.compare_digest(given, token.encode("utf-8")):
        return True
    if prev and (now if now is not None else time.time()) < float(prev_until or 0):
        return hmac.compare_digest(given, prev.encode("utf-8"))
    return False


def public_view(item: Dict[str, Any]) -> Dict[str, Any]:
    """Copy of an integration without its secrets (for status lists and API answers)."""
    out = {k: v for k, v in item.items() if k not in TOKEN_KEYS}
    if item.get("type") == "logstash":
        out["auth_token"] = None
        out["auth_token_set"] = bool(item.get("auth_token"))
    return out
