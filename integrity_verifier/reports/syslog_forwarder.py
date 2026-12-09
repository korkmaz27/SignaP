"""
Syslog Forwarder Module for Security & Audit Events.
Implements RFC 5424 / RFC 3164 compliant event forwarding over UDP and TCP
to multiple SIEM / Syslog targets with zero external pip dependencies.
"""

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import json
import os
import secrets
import socket
import tempfile
import threading
from typing import Dict, Any, List, Optional, Tuple


FACILITY_MAP = {
    "AUTH": 4,          # Security/authorization messages
    "AUTHPRIV": 10,     # Security/authorization messages (private)
    "LOCAL0": 16,
    "LOCAL1": 17,
    "LOCAL2": 18,
    "LOCAL3": 19,
    "LOCAL4": 20,
    "LOCAL5": 21,
    "LOCAL6": 22,
    "LOCAL7": 23,
}

SEVERITY_MAP = {
    "EMERGENCY": 0,
    "ALERT": 1,
    "CRITICAL": 2,
    "ERROR": 3,
    "WARNING": 4,
    "NOTICE": 5,
    "INFO": 6,
    "DEBUG": 7,
}


@dataclass
class SyslogTarget:
    id: str
    name: str
    host: str
    port: int = 514
    protocol: str = "UDP"       # "UDP" or "TCP"
    facility: str = "AUTH"      # Key in FACILITY_MAP
    enabled: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "SyslogTarget":
        return cls(**d)


class SyslogForwarder:
    def __init__(self, config_dir: str):
        self.config_dir = os.path.abspath(config_dir)
        os.makedirs(self.config_dir, exist_ok=True)
        self.config_file = os.path.join(self.config_dir, "syslog_config.json")

        self.enabled: bool = False
        self.targets: Dict[str, SyslogTarget] = {}
        self._lock = threading.RLock()

        self._load_config()

    def _load_config(self) -> None:
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.enabled = bool(data.get("enabled", False))
                    targets_list = data.get("targets", [])
                    for t_dict in targets_list:
                        target = SyslogTarget.from_dict(t_dict)
                        self.targets[target.id] = target
            except Exception:
                pass
        else:
            # Default template target (disabled by default)
            default_target = SyslogTarget(
                id="target_default_siem",
                name="Merkezi SIEM Sunucusu",
                host="127.0.0.1",
                port=514,
                protocol="UDP",
                facility="AUTH",
                enabled=False
            )
            self.targets[default_target.id] = default_target
            self._save_config()

    def _save_config(self) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.config_dir, prefix=".tmp_syslog_")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            data = {
                "enabled": self.enabled,
                "targets": [t.to_dict() for t in self.targets.values()]
            }
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.config_file)

    def get_config(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "targets": [t.to_dict() for t in self.targets.values()]
            }

    def update_config(self, enabled: Optional[bool] = None, targets: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        with self._lock:
            if enabled is not None:
                self.enabled = bool(enabled)
            if targets is not None:
                self.targets.clear()
                for t in targets:
                    target_id = t.get("id") or f"target_{secrets.token_hex(4)}"
                    st = SyslogTarget(
                        id=target_id,
                        name=t.get("name", "Syslog Hedefi"),
                        host=t.get("host", "127.0.0.1"),
                        port=int(t.get("port", 514)),
                        protocol=t.get("protocol", "UDP").upper(),
                        facility=t.get("facility", "AUTH").upper(),
                        enabled=bool(t.get("enabled", True))
                    )
                    self.targets[target_id] = st
            self._save_config()
            return self.get_config()

    def add_target(self, name: str, host: str, port: int = 514, protocol: str = "UDP", facility: str = "AUTH", enabled: bool = True) -> SyslogTarget:
        with self._lock:
            target_id = f"target_{int(datetime.now().timestamp())}_{secrets.token_hex(3)}"
            target = SyslogTarget(
                id=target_id,
                name=name,
                host=host,
                port=port,
                protocol=protocol.upper(),
                facility=facility.upper(),
                enabled=enabled
            )
            self.targets[target_id] = target
            self._save_config()
            return target

    def delete_target(self, target_id: str) -> bool:
        with self._lock:
            if target_id in self.targets:
                del self.targets[target_id]
                self._save_config()
                return True
            return False

    def format_rfc5424(
        self,
        facility_num: int,
        severity_num: int,
        timestamp_str: str,
        hostname: str,
        app_name: str,
        procid: str,
        msgid: str,
        structured_data: str,
        msg: str
    ) -> bytes:
        """Constructs an RFC 5424 compliant syslog packet."""
        pri = (facility_num * 8) + severity_num
        packet = f"<{pri}>1 {timestamp_str} {hostname} {app_name} {procid} {msgid} {structured_data} {msg}\n"
        return packet.encode("utf-8")

    def _send_to_target(self, target: SyslogTarget, packet: bytes) -> Tuple[bool, Optional[str]]:
        """Transmits packet to target host/port with short timeout."""
        try:
            if target.protocol == "TCP":
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(1.0)
                    sock.connect((target.host, target.port))
                    sock.sendall(packet)
            else: # UDP
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(1.0)
                    sock.sendto(packet, (target.host, target.port))
            return True, None
        except Exception as e:
            return False, str(e)

    def send_event(
        self,
        event_type: str,
        username: str,
        client_ip: str = "127.0.0.1",
        message: str = "",
        severity: str = "INFO",
        details: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Dispatches an authentication / security event to all active syslog targets asynchronously.
        Never blocks the caller.
        """
        if not self.enabled:
            return

        with self._lock:
            active_targets = [t for t in self.targets.values() if t.enabled]

        if not active_targets:
            return

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        hostname = socket.gethostname()
        pid = str(os.getpid())

        # Structured Data: [auth@signap user="admin" client_ip="1.2.3.4" ...]
        details_str = ""
        if details:
            details_str = " " + " ".join(f'{k}="{v}"' for k, v in details.items())
        sd = f'[auth@signap user="{username}" client_ip="{client_ip}" event="{event_type}"{details_str}]'

        def _worker():
            for target in active_targets:
                fac = FACILITY_MAP.get(target.facility, 4)
                sev = SEVERITY_MAP.get(severity.upper(), 6)
                packet = self.format_rfc5424(
                    facility_num=fac,
                    severity_num=sev,
                    timestamp_str=now_iso,
                    hostname=hostname,
                    app_name="SignaP",
                    procid=pid,
                    msgid=event_type,
                    structured_data=sd,
                    msg=message
                )
                self._send_to_target(target, packet)

        # Dispatch non-blocking in background daemon thread
        threading.Thread(target=_worker, daemon=True).start()

    def test_target(self, target_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Sends a test syslog packet to verify reachability."""
        with self._lock:
            if target_id and target_id in self.targets:
                targets = [self.targets[target_id]]
            else:
                targets = list(self.targets.values())

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        hostname = socket.gethostname()
        pid = str(os.getpid())
        results = []

        for target in targets:
            fac = FACILITY_MAP.get(target.facility, 4)
            sev = SEVERITY_MAP.get("NOTICE", 5)
            packet = self.format_rfc5424(
                facility_num=fac,
                severity_num=sev,
                timestamp_str=now_iso,
                hostname=hostname,
                app_name="SignaP",
                procid=pid,
                msgid="TEST_PROBE",
                structured_data='[test@signap status="PROBE"]',
                msg=f"SignaP Syslog bağlantı testi mesajı ({target.name} - {target.protocol}:{target.port})"
            )
            success, err = self._send_to_target(target, packet)
            results.append({
                "target_id": target.id,
                "name": target.name,
                "host": target.host,
                "port": target.port,
                "protocol": target.protocol,
                "success": success,
                "error": err
            })

        return results
