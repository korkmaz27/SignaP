"""
RFC 8785 JSON Canonicalization Scheme (JCS) Implementation.
Compliant with RFC 8785 and ECMAScript 6 7.1.12.1 ToString(Number).
Standard library only, zero external dependencies.
"""

from typing import Any, Dict, List, Optional
import math
import re

# Characters that need escaping under RFC 8785: '"', '\\' and U+0000..U+001F.
_NEEDS_ESCAPE = re.compile(r'["\\\x00-\x1f]')


def _format_number(val: Any) -> str:
    """Formats numbers according to ECMAScript 6 7.1.12.1 ToString applied to Number type."""
    if isinstance(val, bool):
        raise TypeError("Boolean value passed to _format_number")
    if isinstance(val, int):
        return str(val)
    if not isinstance(val, float):
        raise TypeError(f"Unsupported numeric type: {type(val)}")

    if math.isnan(val) or math.isinf(val):
        raise ValueError("NaN and Infinity are not permitted in RFC 8785")

    if val == 0.0:
        return "0"

    sign = "-" if val < 0 else ""
    val = abs(val)

    # Use Python's IEEE 754 shortest decimal representation
    r = repr(val)
    if "e" in r.lower():
        parts = r.lower().split("e")
        mantissa_str = parts[0]
        exp_val = int(parts[1])
    else:
        mantissa_str = r
        exp_val = 0

    if "." in mantissa_str:
        dot_idx = mantissa_str.index(".")
        digits = mantissa_str.replace(".", "")
        dec_exp = dot_idx - len(digits) + exp_val
    else:
        digits = mantissa_str
        dec_exp = exp_val

    stripped_digits = digits.lstrip("0")
    if not stripped_digits:
        return "0"

    trailing_zeros = len(stripped_digits) - len(stripped_digits.rstrip("0"))
    s = stripped_digits.rstrip("0")
    k = len(s)
    n = dec_exp + trailing_zeros + k

    if k <= n <= 21:
        out = s + ("0" * (n - k))
    elif 0 < n <= 21:
        out = s[:n] + "." + s[n:]
    elif -6 < n <= 0:
        out = "0." + ("0" * (-n)) + s
    else:
        exp_sign = "+" if (n - 1) >= 0 else "-"
        exp_mag = str(abs(n - 1))
        if k == 1:
            out = s + "e" + exp_sign + exp_mag
        else:
            out = s[0] + "." + s[1:] + "e" + exp_sign + exp_mag

    return sign + out


def _escape_string(s: str) -> str:
    """
    Escapes a string according to RFC 8785 Section 3.2.2.2.
    Only escapes quotation mark, reverse solidus, and control chars U+0000..U+001F.
    """
    if _NEEDS_ESCAPE.search(s) is None:  # fast path: nothing to escape
        return '"' + s + '"'
    res = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            res.append(r'\"')
        elif ch == '\\':
            res.append(r'\\')
        elif ch == '\b':
            res.append(r'\b')
        elif ch == '\f':
            res.append(r'\f')
        elif ch == '\n':
            res.append(r'\n')
        elif ch == '\r':
            res.append(r'\r')
        elif ch == '\t':
            res.append(r'\t')
        elif cp < 0x20:
            res.append(f"\\u{cp:04x}")
        else:
            res.append(ch)
    res.append('"')
    return "".join(res)


def _serialize_to_string(obj: Any) -> str:
    """Recursively serializes python objects into canonical JSON string."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, (int, float)):
        return _format_number(obj)
    if isinstance(obj, str):
        return _escape_string(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(_serialize_to_string(item) for item in obj) + "]"
    if isinstance(obj, dict):
        # Sort keys lexicographically by UTF-16 code units
        sorted_keys = sorted(obj.keys(), key=lambda k: str(k).encode("utf-16-be"))
        parts = []
        for k in sorted_keys:
            key_str = _escape_string(str(k))
            val_str = _serialize_to_string(obj[k])
            parts.append(f"{key_str}:{val_str}")
        return "{" + ",".join(parts) + "}"

    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def canonicalize(obj: Any) -> bytes:
    """
    Produces RFC 8785 Canonical JSON bytes (UTF-8).
    """
    return _serialize_to_string(obj).encode("utf-8")


def get_nested_field(doc: Dict[str, Any], path: str) -> Optional[Any]:
    """Retrieves a nested field by dot notation (e.g. 'http.response.status_code') or literal key."""
    if path in doc:
        return doc[path]
    parts = path.split(".")
    curr: Any = doc
    for p in parts:
        if isinstance(curr, dict) and p in curr:
            curr = curr[p]
        else:
            return None
    return curr


def canonicalize_raw(event_original: Any) -> bytes:
    """
    Canonicalizes raw event representation.
    If event_original is bytes, returns directly.
    If string, returns UTF-8 bytes.
    If dict/other, serializes canonical JSON.
    """
    if isinstance(event_original, bytes):
        return event_original
    if isinstance(event_original, str):
        return event_original.encode("utf-8")
    return canonicalize(event_original)


def canonicalize_fields(doc: Dict[str, Any], field_list: List[str]) -> bytes:
    """
    Canonicalizes specified fields for logsdb or fields mode.
    Constructs an object containing only the configured fields,
    differentiating between missing fields (omitted) and explicit nulls.
    """
    filtered: Dict[str, Any] = {}
    for field in field_list:
        val = get_nested_field(doc, field)
        if val is not None or (field in doc):
            filtered[field] = val
    return canonicalize(filtered)
