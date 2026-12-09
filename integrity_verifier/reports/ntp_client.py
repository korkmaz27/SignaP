"""
NTP & Time Synchronization Management Module for SignaP.
Implements RFC 4330 / RFC 5905 compliant SNTP client and system timezone/clock
integrity verification with zero external pip dependencies.
"""

from datetime import datetime, timezone
import json
import os
import socket
import struct
import tempfile
import threading
import time
from typing import Dict, Any, List, Optional
try:
    import zoneinfo
except ImportError:
    zoneinfo = None


NTP_DELTA = 2208988800  # Seconds between 1900-01-01 and 1970-01-01 Unix Epoch

PRESET_NTP_SERVERS = [
    {"id": "pool.ntp.org", "name": "Global NTP Pool (pool.ntp.org)", "host": "pool.ntp.org", "port": 123},
    {"id": "tr.pool.ntp.org", "name": "Türkiye NTP Havuzu (tr.pool.ntp.org)", "host": "tr.pool.ntp.org", "port": 123},
    {"id": "time.cloudflare.com", "name": "Cloudflare Anycast (time.cloudflare.com)", "host": "time.cloudflare.com", "port": 123},
    {"id": "time.google.com", "name": "Google Public NTP (time.google.com)", "host": "time.google.com", "port": 123},
    {"id": "time.windows.com", "name": "Microsoft Windows Time (time.windows.com)", "host": "time.windows.com", "port": 123},
    {"id": "time.apple.com", "name": "Apple NTP (time.apple.com)", "host": "time.apple.com", "port": 123},
    {"id": "time.nist.gov", "name": "NIST Atomic Clock (time.nist.gov)", "host": "time.nist.gov", "port": 123},
    {"id": "custom", "name": "Özel NTP Sunucusu (Manuel Giriş)", "host": "", "port": 123}
]

STANDARD_TIMEZONES = [
    {"id": "Europe/Istanbul", "name": "Europe/Istanbul (UTC+03:00 - Türkiye)", "offset_hours": 3},
    {"id": "UTC", "name": "UTC (UTC+00:00 - Evrensel Zaman)", "offset_hours": 0},
    {"id": "Europe/London", "name": "Europe/London (UTC+00:00 / BST)", "offset_hours": 0},
    {"id": "Europe/Berlin", "name": "Europe/Berlin (UTC+01:00 / CEST)", "offset_hours": 1},
    {"id": "Europe/Paris", "name": "Europe/Paris (UTC+01:00 / CEST)", "offset_hours": 1},
    {"id": "America/New_York", "name": "America/New_York (UTC-05:00 / EDT)", "offset_hours": -5},
    {"id": "America/Chicago", "name": "America/Chicago (UTC-06:00 / CDT)", "offset_hours": -6},
    {"id": "America/Los_Angeles", "name": "America/Los_Angeles (UTC-08:00 / PDT)", "offset_hours": -8},
    {"id": "Asia/Dubai", "name": "Asia/Dubai (UTC+04:00 - GST)", "offset_hours": 4},
    {"id": "Asia/Tokyo", "name": "Asia/Tokyo (UTC+09:00 - JST)", "offset_hours": 9},
    {"id": "Asia/Singapore", "name": "Asia/Singapore (UTC+08:00 - SGT)", "offset_hours": 8},
    {"id": "Australia/Sydney", "name": "Australia/Sydney (UTC+10:00 / AEST)", "offset_hours": 10},
]


def query_sntp(host: str, port: int = 123, timeout: float = 3.5) -> Dict[str, Any]:
    """
    Performs RFC 4330 / RFC 5905 SNTP packet query over UDP.
    Calculates clock offset, round trip delay, and stratum.
    """
    if not host or not host.strip():
        return {
            "success": False,
            "error": "Sunucu adresi veya IP boş olamaz",
            "host": host,
            "port": port
        }

    host = host.strip()
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(timeout)

    # 48-byte NTP request: LI=0, VN=3 (NTP v3/v4), Mode=3 (Client)
    # (0 << 6) | (3 << 3) | 3 = 0x1B
    req = bytearray(48)
    req[0] = 0x1B

    t1 = time.time()
    try:
        client.sendto(req, (host, port))
        data, _ = client.recvfrom(1024)
        t4 = time.time()
    except socket.timeout:
        return {
            "success": False,
            "error": f"NTP sunucusuna ({host}:{port}) bağlantı zaman aşımına uğradı ({timeout} sn).",
            "host": host,
            "port": port
        }
    except Exception as exc:
        return {
            "success": False,
            "error": f"NTP sorgusu başarısız: {str(exc)}",
            "host": host,
            "port": port
        }
    finally:
        client.close()

    if len(data) < 48:
        return {
            "success": False,
            "error": f"Geçersiz NTP yanıt boyutu ({len(data)} bayt, beklenen en az 48 bayt).",
            "host": host,
            "port": port
        }

    # Parse response packet
    li = (data[0] >> 6) & 0x03
    vn = (data[0] >> 3) & 0x07
    mode = data[0] & 0x07
    stratum = data[1]
    poll = struct.unpack('!b', data[2:3])[0]
    precision = struct.unpack('!b', data[3:4])[0]

    # Root delay & dispersion (in seconds, 16-bit integer, 16-bit fraction)
    root_delay_raw, root_disp_raw = struct.unpack('!II', data[4:12])
    root_delay_ms = round((root_delay_raw / 65536.0) * 1000, 2)
    root_disp_ms = round((root_disp_raw / 65536.0) * 1000, 2)

    # Reference ID
    ref_id_raw = data[12:16]
    if stratum in (0, 1):
        try:
            ref_id = ref_id_raw.decode('ascii', errors='ignore').strip('\x00')
        except Exception:
            ref_id = ref_id_raw.hex()
    else:
        # For stratum 2+, ref_id is IPv4 address
        ref_id = ".".join(str(b) for b in ref_id_raw)

    # Timestamps (64-bit: 32-bit seconds since 1900, 32-bit fraction)
    # Receive timestamp t2 (bytes 32:40)
    sec_rx, frac_rx = struct.unpack('!II', data[32:40])
    t2 = (sec_rx - NTP_DELTA) + (frac_rx / (2**32)) if sec_rx > 0 else 0.0

    # Transmit timestamp t3 (bytes 40:48)
    sec_tx, frac_tx = struct.unpack('!II', data[40:48])
    t3 = (sec_tx - NTP_DELTA) + (frac_tx / (2**32))

    # Calculate offset and round-trip delay
    if t2 > 0:
        offset_sec = ((t2 - t1) + (t3 - t4)) / 2.0
        delay_sec = (t4 - t1) - (t3 - t2)
    else:
        # Fallback if server did not set rx timestamp
        offset_sec = t3 - t4
        delay_sec = t4 - t1

    offset_ms = round(offset_sec * 1000.0, 2)
    delay_ms = round(max(0.0, delay_sec) * 1000.0, 2)

    server_iso = datetime.fromtimestamp(t3, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    client_iso = datetime.fromtimestamp(t4, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    stratum_desc = "Stratum 1 (Birincil Atomik Referans)" if stratum == 1 else (
        f"Stratum {stratum} (İkincil NTP Referansı)" if 2 <= stratum <= 15 else (
            "Stratum 0 (Belirsiz / Kiss-o'-Death)" if stratum == 0 else "Senkronize Değil (Stratum 16)"
        )
    )

    return {
        "success": True,
        "host": host,
        "port": port,
        "stratum": stratum,
        "stratum_desc": stratum_desc,
        "leap_indicator": li,
        "version": vn,
        "mode": mode,
        "offset_ms": offset_ms,
        "round_trip_delay_ms": delay_ms,
        "root_delay_ms": root_delay_ms,
        "root_dispersion_ms": root_disp_ms,
        "ref_id": ref_id,
        "server_time": server_iso,
        "local_time": client_iso,
        "query_timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "OK" if abs(offset_ms) <= 1000 else "DRIFT_EXCEEDED"
    }


class NTPManager:
    """
    Manages host clock synchronization configuration, timezone resolution,
    and periodic or on-demand SNTP queries for SignaP audit log integrity.
    """

    def __init__(self, config_dir: str):
        self.config_dir = os.path.abspath(config_dir)
        os.makedirs(self.config_dir, exist_ok=True)
        self.config_file = os.path.join(self.config_dir, "ntp_config.json")
        self._lock = threading.RLock()

        self.enabled: bool = True
        self.primary_server: str = "pool.ntp.org"
        self.port: int = 123
        self.preset_id: str = "pool.ntp.org"
        self.timezone_name: str = "Europe/Istanbul"
        self.max_drift_threshold_ms: int = 1000
        self.auto_sync_check: bool = True
        self.last_sync_result: Optional[Dict[str, Any]] = None

        self._load_config()

    def _load_config(self) -> None:
        with self._lock:
            if os.path.exists(self.config_file):
                try:
                    with open(self.config_file, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    self.enabled = bool(data.get("enabled", True))
                    self.primary_server = str(data.get("primary_server", "pool.ntp.org"))
                    self.port = int(data.get("port", 123))
                    self.preset_id = str(data.get("preset_id", "pool.ntp.org"))
                    self.timezone_name = str(data.get("timezone", "Europe/Istanbul"))
                    self.max_drift_threshold_ms = int(data.get("max_drift_threshold_ms", 1000))
                    self.auto_sync_check = bool(data.get("auto_sync_check", True))
                    self.last_sync_result = data.get("last_sync_result")
                except Exception:
                    # Fallback to sensible defaults
                    pass

    def _save_config(self) -> None:
        with self._lock:
            data = {
                "enabled": self.enabled,
                "primary_server": self.primary_server,
                "port": self.port,
                "preset_id": self.preset_id,
                "timezone": self.timezone_name,
                "max_drift_threshold_ms": self.max_drift_threshold_ms,
                "auto_sync_check": self.auto_sync_check,
                "last_sync_result": self.last_sync_result
            }
            tmp_fd, tmp_path = tempfile.mkstemp(dir=self.config_dir, prefix="ntp_cfg_", suffix=".tmp")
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

    def get_time_info(self) -> Dict[str, Any]:
        """Returns current host time in UTC and configured timezone."""
        now_utc = datetime.now(timezone.utc)
        utc_str = now_utc.strftime("%Y-%m-%d %H:%M:%S UTC")

        local_str = utc_str
        tz_offset_str = "+00:00"

        if zoneinfo:
            try:
                tz = zoneinfo.ZoneInfo(self.timezone_name)
                now_local = datetime.now(tz)
                local_str = now_local.strftime("%Y-%m-%d %H:%M:%S")
                offset = now_local.utcoffset()
                if offset:
                    tot_sec = int(offset.total_seconds())
                    sign = "+" if tot_sec >= 0 else "-"
                    hrs = abs(tot_sec) // 3600
                    mins = (abs(tot_sec) % 3600) // 60
                    tz_offset_str = f"{sign}{hrs:02d}:{mins:02d}"
                else:
                    tz_offset_str = "+00:00"
            except Exception:
                pass

        return {
            "utc_time": utc_str,
            "local_time": local_str,
            "timezone": self.timezone_name,
            "timezone_offset": tz_offset_str,
            "timestamp": time.time()
        }

    def get_config(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "primary_server": self.primary_server,
                "port": self.port,
                "preset_id": self.preset_id,
                "timezone": self.timezone_name,
                "max_drift_threshold_ms": self.max_drift_threshold_ms,
                "auto_sync_check": self.auto_sync_check,
                "preset_servers": PRESET_NTP_SERVERS,
                "timezones": STANDARD_TIMEZONES,
                "current_time": self.get_time_info(),
                "last_sync": self.last_sync_result
            }

    def update_config(self, data: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            if "enabled" in data:
                self.enabled = bool(data["enabled"])
            if "primary_server" in data and data["primary_server"]:
                self.primary_server = str(data["primary_server"]).strip()
            if "port" in data:
                try:
                    p = int(data["port"])
                    if 1 <= p <= 65535:
                        self.port = p
                except (ValueError, TypeError):
                    pass
            if "preset_id" in data:
                self.preset_id = str(data["preset_id"])
            if "timezone" in data and data["timezone"]:
                self.timezone_name = str(data["timezone"]).strip()
            if "max_drift_threshold_ms" in data:
                try:
                    self.max_drift_threshold_ms = max(50, int(data["max_drift_threshold_ms"]))
                except (ValueError, TypeError):
                    pass
            if "auto_sync_check" in data:
                self.auto_sync_check = bool(data["auto_sync_check"])

            self._save_config()
            return self.get_config()

    def sync_test(self, server: Optional[str] = None, port: Optional[int] = None) -> Dict[str, Any]:
        """
        Executes a test query against the specified server or configured primary server,
        updates internal last_sync_result, and persists the result.
        """
        host = server or self.primary_server
        p = port or self.port

        res = query_sntp(host, p)
        if res.get("success"):
            drift_ok = abs(res.get("offset_ms", 0)) <= self.max_drift_threshold_ms
            res["drift_status"] = "IN_SPEC" if drift_ok else "EXCEEDS_THRESHOLD"
            res["max_allowed_drift_ms"] = self.max_drift_threshold_ms

        with self._lock:
            self.last_sync_result = res
            try:
                self._save_config()
            except Exception:
                pass

        return res
