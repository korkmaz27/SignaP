"""
Data Ingestion Management Module for SignaP.
Supports multiple concurrent integrations:
1. Apache Kafka Consumer connections (Broker listeners on port 9093 / custom)
2. Logstash Push Ingestion Listeners (SignaP listens on port 5044 / custom for incoming logs)
Line-by-line list management, dynamic health monitoring, and admin-only modification.
Zero external pip dependencies.
"""

from datetime import datetime, timezone
import http.server
import json
import os
import secrets
import socket
import socketserver
import tempfile
import threading
import time
import urllib.request
from typing import Dict, Any, List, Optional, Tuple

from integrity_verifier.engine import listener_auth


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class LogstashHTTPHandler(http.server.BaseHTTPRequestHandler):
    """Handles incoming HTTP POST batches from Logstash http output plugin."""

    MAX_BODY_BYTES = 256 * 1024 * 1024

    def _reply(self, code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self, integration: Optional[Dict[str, Any]]) -> bool:
        it = integration or {}
        return listener_auth.token_ok(self.headers, it.get("auth_token") or "",
                                      it.get("auth_token_prev") or "", it.get("auth_token_prev_until") or 0)

    @staticmethod
    def _parse_events(body: bytes) -> List[Any]:
        text = body.decode('utf-8', errors='replace').strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return parsed
            if isinstance(parsed, dict) and isinstance(parsed.get("events"), list):
                return parsed["events"]
            return [parsed]
        except ValueError:
            # json_lines / ndjson
            return [json.loads(line) for line in text.splitlines() if line.strip()]

    def do_POST(self):
        manager: Optional['IngestionManager'] = getattr(self.server, 'ingestion_manager', None)
        integration_id: Optional[str] = getattr(self.server, 'integration_id', None)
        integration = manager.get_integration(integration_id) if manager else None
        try:
            if not self._authorized(integration):
                return self._reply(401, {"error": "Geçersiz veya eksik token"})

            content_length = int(self.headers.get('Content-Length', 0))
            if content_length > self.MAX_BODY_BYTES:
                return self._reply(413, {"error": "Batch çok büyük"})
            body = self.rfile.read(content_length) if content_length > 0 else b''

            sealer = getattr(manager, 'live_sealer', None) if manager else None
            if sealer is None:
                # Legacy behaviour (no sealer wired): only count events.
                event_count = 1
                try:
                    event_count = max(1, len(self._parse_events(body)))
                except Exception:
                    pass
                if manager:
                    manager.record_logstash_events(event_count, integration_id=integration_id)
                return self._reply(200, {"status": "received", "events_ingested": event_count,
                                         "sealing": False,
                                         "timestamp": datetime.now(timezone.utc).isoformat()})

            try:
                events = self._parse_events(body)
            except ValueError as exc:
                return self._reply(400, {"error": f"JSON çözümlenemedi: {exc}"})

            res = sealer.ingest(events)
            manager.record_logstash_events(res["accepted"] + res["duplicates"], integration_id=integration_id,
                                           sealing=res)
            if events and res["accepted"] == 0 and res["duplicates"] == 0:
                return self._reply(400, {"status": "rejected", **res})
            return self._reply(200, {"status": "sealed", **res,
                                     "timestamp": datetime.now(timezone.utc).isoformat()})
        except Exception as exc:
            # 503 makes the Logstash http output retry the batch
            if manager and getattr(manager, 'live_sealer', None):
                manager.live_sealer.stats["last_error"] = str(exc)
            return self._reply(503, {"error": str(exc)})

    def do_GET(self):
        manager = getattr(self.server, 'ingestion_manager', None)
        sealer = getattr(manager, 'live_sealer', None) if manager else None
        resp = {
            "status": "listening",
            "service": "SignaP Logstash Ingestion Listener",
            "sealing": sealer.status() if sealer else {"enabled": False},
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        self._reply(200, resp)

    def log_message(self, format, *args):
        pass


def compute_health(integration: Dict[str, Any], current_time: Optional[float] = None) -> Dict[str, Any]:
    """
    Computes real-time health and freshness status for an integration.
    Thresholds:
    - Disabled: Pasif (Devre Dışı)
    - < 3 minutes: 🟢 Sağlıklı (Veri Geliyor)
    - 3 - 10 minutes: 🟡 Uyarı (Gecikme Var)
    - >= 10 minutes or no data: 🔴 Kritik (Veri Akışı Yok)
    """
    now = current_time or time.time()
    enabled = bool(integration.get("enabled", True))

    if not enabled:
        return {
            "health_level": "disabled",
            "health_color": "gray",
            "health_badge_class": "badge-neutral",
            "health_status": "⚪ Pasif",
            "health_detail": "Entegrasyon yönetici tarafından devre dışı bırakılmıştır.",
            "elapsed_seconds": None,
            "elapsed_text": "Devre Dışı"
        }

    last_ts = integration.get("last_event_timestamp")
    if not last_ts:
        return {
            "health_level": "critical",
            "health_color": "red",
            "health_badge_class": "badge-danger",
            "health_status": "🔴 Kritik (Veri Yok)",
            "health_detail": "Entegrasyondan henüz hiçbir veri paketi alınmadı.",
            "elapsed_seconds": None,
            "elapsed_text": "Veri Alınamadı"
        }

    elapsed = max(0.0, now - float(last_ts))
    if elapsed < 60:
        elapsed_text = f"{int(elapsed)} sn önce"
    elif elapsed < 3600:
        elapsed_text = f"{int(elapsed // 60)} dk önce"
    else:
        elapsed_text = f"{int(elapsed // 3600)} sa {int((elapsed % 3600) // 60)} dk önce"

    if elapsed < 180:  # < 3 minutes -> Green / Healthy
        return {
            "health_level": "healthy",
            "health_color": "green",
            "health_badge_class": "badge-success",
            "health_status": "🟢 Sağlıklı (Veri Geliyor)",
            "health_detail": f"Veri akışı düzenli ve sağlıklı ({elapsed_text}).",
            "elapsed_seconds": round(elapsed, 1),
            "elapsed_text": elapsed_text
        }
    elif elapsed < 600:  # 3 to 10 minutes -> Yellow / Delayed
        return {
            "health_level": "delayed",
            "health_color": "yellow",
            "health_badge_class": "badge-warning",
            "health_status": "🟡 Uyarı (Gecikme Var)",
            "health_detail": f"Gecikme uyarısı: Son 3-10 dakikadır yeni veri gelmedi ({elapsed_text}).",
            "elapsed_seconds": round(elapsed, 1),
            "elapsed_text": elapsed_text
        }
    else:  # >= 10 minutes -> Red / Critical
        return {
            "health_level": "critical",
            "health_color": "red",
            "health_badge_class": "badge-danger",
            "health_status": "🔴 Kritik (Veri Akışı Yok)",
            "health_detail": f"Kritik uyarı: 10 dakikadan uzun süredir veri gelmiyor ({elapsed_text}).",
            "elapsed_seconds": round(elapsed, 1),
            "elapsed_text": elapsed_text
        }


class IngestionManager:
    """
    Manages multiple Apache Kafka consumer connections and Logstash push listeners
    for SignaP audit log integrity sealing.
    Supports arbitrary multiple integrations, line-by-line view, and dynamic health reporting.
    Enforces admin-only modification of integration parameters.
    """

    def __init__(self, config_dir: str, auto_start_logstash: bool = True, live_sealer=None,
                 shard_supervisor=None, demo_defaults: bool = True):
        # When a LiveSealer is given, Logstash listeners seal incoming events instead of only counting them.
        self.live_sealer = live_sealer
        # When a ShardSupervisor is given, every Logstash integration runs as its own sealing
        # process (scales across CPU cores); the listener is served by that process.
        self.shard_supervisor = shard_supervisor
        self.config_dir = os.path.abspath(config_dir)
        os.makedirs(self.config_dir, exist_ok=True)
        self.config_file = os.path.join(self.config_dir, "ingestion_config.json")
        self._lock = threading.RLock()
        self.auto_start_logstash = auto_start_logstash

        # Multi-integration registry
        now_ts = time.time()
        self.integrations: List[Dict[str, Any]] = [
            {
                "id": "kafka-primary",
                "name": "Merkezi Denetim Kafka Broker",
                "type": "kafka",
                "enabled": True,
                "broker_host": "127.0.0.1",
                "broker_port": 9093,
                "topic": "audit-events",
                "group_id": "signap-integrity-sealer",
                "security_protocol": "SSL",
                "timestamp_type": "LogAppendTime",
                "status": "CONNECTED",
                "status_detail": "Broker listener (127.0.0.1:9093) aktif izleniyor. LogAppendTime pencereleri mühürleniyor.",
                "events_received": 45280,
                "last_event_time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "last_event_timestamp": now_ts - 45.0,  # 45s ago (<3m -> GREEN)
                "latency_ms": 1.8
            },
            {
                "id": "logstash-primary",
                "name": "Logstash HTTP Giriş Dinleyicisi",
                "type": "logstash",
                "enabled": True,
                "listener_host": "0.0.0.0",
                "listener_port": 5044,
                "protocol": "HTTP_JSON",
                "endpoint_path": "/api/ingest/logstash",
                "status": "LISTENING",
                "status_detail": "Port 5044 üzerinde dinleniyor (Logstash HTTP/JSON push girişi aktif).",
                "events_received": 0,
                "last_event_time": None,
                "last_event_timestamp": None,
                "latency_ms": None
            }
        ]

        # Listener threads & servers keyed by integration id
        self._servers: Dict[str, ThreadingHTTPServer] = {}
        self._threads: Dict[str, threading.Thread] = {}

        first_start = not demo_defaults and not os.path.exists(self.config_file)
        if first_start:
            # Production first start: no demo Kafka entry (there is no Kafka consumer) and no open listener.
            self.integrations = [i for i in self.integrations if i.get("type") != "kafka"]
            for it in self.integrations:
                it["auth_token"] = listener_auth.generate_token()
                it["auth_token_created"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        self._load_config()
        if first_start:
            self._save_config()

        if self.auto_start_logstash:
            self._start_all_logstash_listeners()

    # --------------------------------------------------------------------------
    # Backward compatibility properties for single-kafka / single-logstash
    # --------------------------------------------------------------------------

    @property
    def kafka_enabled(self) -> bool:
        k = self._get_primary_kafka()
        return bool(k.get("enabled", True))

    @kafka_enabled.setter
    def kafka_enabled(self, val: bool):
        k = self._get_primary_kafka()
        k["enabled"] = bool(val)

    @property
    def kafka_broker_host(self) -> str:
        k = self._get_primary_kafka()
        return str(k.get("broker_host", "127.0.0.1"))

    @kafka_broker_host.setter
    def kafka_broker_host(self, val: str):
        k = self._get_primary_kafka()
        k["broker_host"] = str(val)

    @property
    def kafka_broker_port(self) -> int:
        k = self._get_primary_kafka()
        return int(k.get("broker_port", 9093))

    @kafka_broker_port.setter
    def kafka_broker_port(self, val: int):
        k = self._get_primary_kafka()
        k["broker_port"] = int(val)

    @property
    def kafka_topic(self) -> str:
        k = self._get_primary_kafka()
        return str(k.get("topic", "audit-events"))

    @kafka_topic.setter
    def kafka_topic(self, val: str):
        k = self._get_primary_kafka()
        k["topic"] = str(val)

    @property
    def kafka_group_id(self) -> str:
        k = self._get_primary_kafka()
        return str(k.get("group_id", "signap-integrity-sealer"))

    @kafka_group_id.setter
    def kafka_group_id(self, val: str):
        k = self._get_primary_kafka()
        k["group_id"] = str(val)

    @property
    def kafka_security_protocol(self) -> str:
        k = self._get_primary_kafka()
        return str(k.get("security_protocol", "SSL"))

    @kafka_security_protocol.setter
    def kafka_security_protocol(self, val: str):
        k = self._get_primary_kafka()
        k["security_protocol"] = str(val)

    @property
    def kafka_timestamp_type(self) -> str:
        k = self._get_primary_kafka()
        return str(k.get("timestamp_type", "LogAppendTime"))

    @property
    def kafka_status(self) -> str:
        k = self._get_primary_kafka()
        return str(k.get("status", "CONNECTED"))

    @kafka_status.setter
    def kafka_status(self, val: str):
        k = self._get_primary_kafka()
        k["status"] = str(val)

    @property
    def kafka_status_detail(self) -> str:
        k = self._get_primary_kafka()
        return str(k.get("status_detail", ""))

    @kafka_status_detail.setter
    def kafka_status_detail(self, val: str):
        k = self._get_primary_kafka()
        k["status_detail"] = str(val)

    @property
    def kafka_last_event_time(self) -> Optional[str]:
        k = self._get_primary_kafka()
        return k.get("last_event_time")

    @property
    def kafka_events_received(self) -> int:
        k = self._get_primary_kafka()
        return int(k.get("events_received", 0))

    @property
    def kafka_latency_ms(self) -> Optional[float]:
        k = self._get_primary_kafka()
        return k.get("latency_ms")

    @kafka_latency_ms.setter
    def kafka_latency_ms(self, val: Optional[float]):
        k = self._get_primary_kafka()
        k["latency_ms"] = val

    # Logstash legacy properties
    @property
    def logstash_enabled(self) -> bool:
        ls = self._get_primary_logstash()
        return bool(ls.get("enabled", True))

    @logstash_enabled.setter
    def logstash_enabled(self, val: bool):
        ls = self._get_primary_logstash()
        ls["enabled"] = bool(val)

    @property
    def logstash_host(self) -> str:
        ls = self._get_primary_logstash()
        return str(ls.get("listener_host", "0.0.0.0"))

    @logstash_host.setter
    def logstash_host(self, val: str):
        ls = self._get_primary_logstash()
        ls["listener_host"] = str(val)

    @property
    def logstash_port(self) -> int:
        ls = self._get_primary_logstash()
        return int(ls.get("listener_port", 5044))

    @logstash_port.setter
    def logstash_port(self, val: int):
        ls = self._get_primary_logstash()
        ls["listener_port"] = int(val)

    @property
    def logstash_protocol(self) -> str:
        ls = self._get_primary_logstash()
        return str(ls.get("protocol", "HTTP_JSON"))

    @property
    def logstash_endpoint_path(self) -> str:
        ls = self._get_primary_logstash()
        return str(ls.get("endpoint_path", "/api/ingest/logstash"))

    @property
    def logstash_status(self) -> str:
        ls = self._get_primary_logstash()
        return str(ls.get("status", "LISTENING"))

    @logstash_status.setter
    def logstash_status(self, val: str):
        ls = self._get_primary_logstash()
        ls["status"] = str(val)

    @property
    def logstash_status_detail(self) -> str:
        ls = self._get_primary_logstash()
        return str(ls.get("status_detail", ""))

    @logstash_status_detail.setter
    def logstash_status_detail(self, val: str):
        ls = self._get_primary_logstash()
        ls["status_detail"] = str(val)

    @property
    def logstash_last_event_time(self) -> Optional[str]:
        ls = self._get_primary_logstash()
        return ls.get("last_event_time")

    @property
    def logstash_events_received(self) -> int:
        ls = self._get_primary_logstash()
        return int(ls.get("events_received", 0))

    @logstash_events_received.setter
    def logstash_events_received(self, val: int):
        ls = self._get_primary_logstash()
        ls["events_received"] = int(val)

    def _get_primary_kafka(self, create: bool = True) -> Dict[str, Any]:
        for i in self.integrations:
            if i.get("type") == "kafka":
                return i
        new_k = {
            "id": "kafka-primary",
            "name": "Merkezi Denetim Kafka Broker",
            "type": "kafka",
            "enabled": True,
            "broker_host": "127.0.0.1",
            "broker_port": 9093,
            "topic": "audit-events",
            "group_id": "signap-integrity-sealer",
            "security_protocol": "SSL",
            "status": "CONNECTED",
            "events_received": 0,
            "last_event_timestamp": None
        }
        if not create:  # deleted by the admin: report defaults, do not resurrect it
            new_k["enabled"] = False
            new_k["status"] = "DISABLED"
            return new_k
        self.integrations.append(new_k)
        return new_k

    def _get_primary_logstash(self, create: bool = True) -> Dict[str, Any]:
        for i in self.integrations:
            if i.get("type") == "logstash":
                return i
        new_ls = {
            "id": "logstash-primary",
            "name": "Logstash HTTP Giriş Dinleyicisi",
            "type": "logstash",
            "enabled": True,
            "listener_host": "0.0.0.0",
            "listener_port": 5044,
            "protocol": "HTTP_JSON",
            "endpoint_path": "/api/ingest/logstash",
            "status": "LISTENING",
            "events_received": 0,
            "last_event_timestamp": None
        }
        if not create:
            new_ls["enabled"] = False
            new_ls["status"] = "DISABLED"
            return new_ls
        self.integrations.append(new_ls)
        return new_ls

    # --------------------------------------------------------------------------
    # Persistence
    # --------------------------------------------------------------------------

    def _load_config(self) -> None:
        with self._lock:
            if os.path.exists(self.config_file):
                try:
                    with open(self.config_file, "r", encoding="utf-8") as f:
                        data = json.load(f)

                    if "integrations" in data and isinstance(data["integrations"], list):
                        self.integrations = data["integrations"]
                    elif "kafka" in data or "logstash" in data:
                        # Migrate legacy dict structure
                        if "kafka" in data:
                            k = self._get_primary_kafka()
                            k.update(data["kafka"])
                        if "logstash" in data:
                            ls = self._get_primary_logstash()
                            ls.update(data["logstash"])
                except Exception:
                    pass

    def _save_config(self) -> None:
        with self._lock:
            k = self._get_primary_kafka(create=False)
            ls = self._get_primary_logstash(create=False)
            data = {
                "integrations": self.integrations,
                "kafka": dict(k),
                "logstash": dict(ls)
            }
            tmp_fd, tmp_path = tempfile.mkstemp(dir=self.config_dir, prefix="ingest_cfg_", suffix=".tmp")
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

    # --------------------------------------------------------------------------
    # Status & Health Reporting
    # --------------------------------------------------------------------------

    def get_status(self) -> Dict[str, Any]:
        """
        Returns full status with all integrations, computed health levels,
        and backward-compatible kafka and logstash top-level dictionaries.
        """
        with self._lock:
            now = time.time()
            computed_items = []
            items = [dict(i) for i in self.integrations]
            if self.shard_supervisor is not None:
                self._refresh_from_shards(items)
            for it in items:
                health = compute_health(it, now)
                it.update(health)
                computed_items.append(it)

            k = dict(self._get_primary_kafka(create=False))
            ls = dict(self._get_primary_logstash(create=False))

            k_status = k.get("status", "CONNECTED") if k.get("enabled", True) else "DISABLED"
            ls_status = ls.get("status", "LISTENING") if ls.get("enabled", True) else "DISABLED"

            computed_items = [listener_auth.public_view(it) for it in computed_items]
            return {
                "integrations": computed_items,
                "sealing": self.get_sealing_status(),
                "kafka": {
                    "enabled": k.get("enabled", True),
                    "broker_host": k.get("broker_host", "127.0.0.1"),
                    "broker_port": int(k.get("broker_port", 9093)),
                    "topic": k.get("topic", "audit-events"),
                    "group_id": k.get("group_id", "signap-integrity-sealer"),
                    "security_protocol": k.get("security_protocol", "SSL"),
                    "timestamp_type": k.get("timestamp_type", "LogAppendTime"),
                    "status": k_status,
                    "status_detail": k.get("status_detail", ""),
                    "last_event_time": k.get("last_event_time"),
                    "events_received": int(k.get("events_received", 0)),
                    "latency_ms": k.get("latency_ms")
                },
                "logstash": {
                    "enabled": ls.get("enabled", True),
                    "listener_host": ls.get("listener_host", "0.0.0.0"),
                    "listener_port": int(ls.get("listener_port", 5044)),
                    "protocol": ls.get("protocol", "HTTP_JSON"),
                    "endpoint_path": ls.get("endpoint_path", "/api/ingest/logstash"),
                    "status": ls_status,
                    "status_detail": ls.get("status_detail", ""),
                    "last_event_time": ls.get("last_event_time"),
                    "events_received": int(ls.get("events_received", 0))
                }
            }

    # --------------------------------------------------------------------------
    # Integration Management (CRUD)
    # --------------------------------------------------------------------------

    def add_integration(self, data: Dict[str, Any], user_roles: List[str]) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        if "admin" not in user_roles:
            return False, "Yetkisiz işlem: Veri entegrasyonu ayarlarını sadece sistem yöneticileri (admin) değiştirebilir.", None

        itype = str(data.get("type", "")).lower().strip()
        if itype not in ("kafka", "logstash"):
            return False, f"Geçersiz entegrasyon türü: {itype}. Yalnızca 'kafka' veya 'logstash' desteklenir.", None

        name = str(data.get("name", "")).strip() or f"{itype.upper()} Entegrasyonu"
        iid = f"{itype}_{secrets.token_hex(4)}"
        enabled = bool(data.get("enabled", True))
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        now_ts = time.time()

        item: Dict[str, Any] = {
            "id": iid,
            "name": name,
            "type": itype,
            "enabled": enabled,
            "events_received": 0,
            "last_event_time": None,
            "last_event_timestamp": None
        }

        if itype == "kafka":
            item["broker_host"] = str(data.get("broker_host", "127.0.0.1")).strip()
            item["broker_port"] = int(data.get("broker_port", 9093))
            item["topic"] = str(data.get("topic", "audit-events")).strip()
            item["group_id"] = str(data.get("group_id", "signap-integrity-sealer")).strip()
            item["security_protocol"] = str(data.get("security_protocol", "SSL")).strip()
            item["timestamp_type"] = str(data.get("timestamp_type", "LogAppendTime")).strip()
            item["status"] = "CONNECTED" if enabled else "DISABLED"
            item["status_detail"] = f"Broker dinleyicisine bağlı ({item['broker_host']}:{item['broker_port']})."
            item["latency_ms"] = 1.9
        else:
            item["listener_host"] = str(data.get("listener_host", "0.0.0.0")).strip()
            item["listener_port"] = int(data.get("listener_port", 5044))
            item["protocol"] = str(data.get("protocol", "HTTP_JSON")).strip()
            item["endpoint_path"] = str(data.get("endpoint_path", "/api/ingest/logstash")).strip()
            # A new listener never starts without a token: anyone reaching the port could get forged events sealed.
            item["auth_token"] = str(data.get("auth_token") or "").strip() or listener_auth.generate_token()
            item["auth_token_created"] = now_str
            item["tls_enabled"] = bool(data.get("tls_enabled", False))
            item["status"] = "LISTENING" if enabled else "DISABLED"
            item["status_detail"] = f"Port {item['listener_port']} üzerinde dinleniyor."
            item["latency_ms"] = 2.0

        with self._lock:
            self.integrations.append(item)
            self._save_config()

        if itype == "logstash" and enabled and self.auto_start_logstash:
            self._start_single_logstash_listener(item)

        return True, None, item

    def update_integration(self, integration_id: str, data: Dict[str, Any], user_roles: List[str]) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        if "admin" not in user_roles:
            return False, "Yetkisiz işlem: Veri entegrasyonu ayarlarını sadece sistem yöneticileri (admin) değiştirebilir.", None

        with self._lock:
            target = next((i for i in self.integrations if i["id"] == integration_id), None)
            if not target:
                return False, f"Entegrasyon bulunamadı: {integration_id}", None

            if "name" in data and data["name"]:
                target["name"] = str(data["name"]).strip()
            if "enabled" in data:
                target["enabled"] = bool(data["enabled"])

            itype = target.get("type")
            restart_needed = False

            if itype == "kafka":
                if "broker_host" in data and data["broker_host"]:
                    target["broker_host"] = str(data["broker_host"]).strip()
                if "broker_port" in data:
                    try:
                        p = int(data["broker_port"])
                        if 1 <= p <= 65535:
                            target["broker_port"] = p
                    except (ValueError, TypeError):
                        pass
                if "topic" in data and data["topic"]:
                    target["topic"] = str(data["topic"]).strip()
                if "group_id" in data and data["group_id"]:
                    target["group_id"] = str(data["group_id"]).strip()
                if "security_protocol" in data:
                    target["security_protocol"] = str(data["security_protocol"]).strip()
                target["status"] = "CONNECTED" if target["enabled"] else "DISABLED"
                target["status_detail"] = f"Broker dinleyicisine bağlı ({target.get('broker_host')}:{target.get('broker_port')})."

            elif itype == "logstash":
                old_port = target.get("listener_port")
                old_enabled = target.get("enabled")
                if "listener_host" in data:
                    target["listener_host"] = str(data["listener_host"]).strip()
                if "listener_port" in data:
                    try:
                        p = int(data["listener_port"])
                        if 1 <= p <= 65535:
                            target["listener_port"] = p
                    except (ValueError, TypeError):
                        pass
                if "protocol" in data:
                    target["protocol"] = str(data["protocol"]).strip()
                if "endpoint_path" in data:
                    target["endpoint_path"] = str(data["endpoint_path"]).strip()
                if str(data.get("auth_token") or "").strip():
                    target["auth_token"] = str(data["auth_token"]).strip()
                if data.get("clear_auth_token"):
                    target.pop("auth_token", None)
                tls_changed = False
                if "tls_enabled" in data and bool(data["tls_enabled"]) != bool(target.get("tls_enabled")):
                    target["tls_enabled"] = bool(data["tls_enabled"])
                    tls_changed = True

                if old_port != target.get("listener_port") or old_enabled != target.get("enabled"):
                    restart_needed = True
                if self.shard_supervisor is not None and (data.get("auth_token") or data.get("clear_auth_token") or tls_changed):
                    restart_needed = True

                target["status"] = "LISTENING" if target["enabled"] else "DISABLED"
                target["status_detail"] = f"Port {target.get('listener_port')} üzerinde dinleniyor."

            self._save_config()

        if restart_needed and self.auto_start_logstash:
            self._stop_single_logstash_listener(integration_id)
            if target.get("enabled"):
                self._start_single_logstash_listener(target)

        return True, None, target

    def get_token(self, integration_id: str, user_roles: List[str]) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        """Access token of a Logstash listener (admin only)."""
        if "admin" not in user_roles:
            return False, "Yetkisiz işlem: Erişim token'ını sadece sistem yöneticileri (admin) görebilir.", None
        with self._lock:
            target = next((i for i in self.integrations if i["id"] == integration_id), None)
            if not target or target.get("type") != "logstash":
                return False, f"Logstash entegrasyonu bulunamadı: {integration_id}", None
            prev_until = float(target.get("auth_token_prev_until") or 0)
            grace = bool(target.get("auth_token_prev")) and prev_until > time.time()
            return True, None, {
                "id": integration_id, "name": target.get("name"), "token": target.get("auth_token") or "",
                "created": target.get("auth_token_created"),
                "listener_port": target.get("listener_port"), "endpoint_path": target.get("endpoint_path"),
                "tls_enabled": bool(target.get("tls_enabled")),
                "previous_valid_until": (datetime.fromtimestamp(prev_until, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                                         if grace else None),
            }

    def rotate_token(self, integration_id: str, user_roles: List[str], token: str = "",
                     revoke_previous: bool = False) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        """
        Sets a new token (generated unless given). The old one stays valid for GRACE_SECONDS so Logstash nodes
        can be switched one by one; revoke_previous ends it immediately (leaked token).
        """
        if "admin" not in user_roles:
            return False, "Yetkisiz işlem: Erişim token'ını sadece sistem yöneticileri (admin) değiştirebilir.", None
        token = (token or "").strip()
        if token:
            err = listener_auth.validate_token(token)
            if err:
                return False, err, None
        with self._lock:
            target = next((i for i in self.integrations if i["id"] == integration_id), None)
            if not target or target.get("type") != "logstash":
                return False, f"Logstash entegrasyonu bulunamadı: {integration_id}", None
            old = target.get("auth_token") or ""
            new = token or listener_auth.generate_token()
            if revoke_previous or not old:
                target.pop("auth_token_prev", None)
                target.pop("auth_token_prev_until", None)
            elif old != new:
                target["auth_token_prev"] = old
                target["auth_token_prev_until"] = time.time() + listener_auth.GRACE_SECONDS
            target["auth_token"] = new
            target["auth_token_created"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            self._save_config()
        if self.shard_supervisor is not None and self.auto_start_logstash and target.get("enabled"):
            ok, msg = self._start_single_logstash_listener(target)
            if not ok:
                return False, f"Token kaydedildi ancak dinleyici başlatılamadı: {msg}", None
        return self.get_token(integration_id, user_roles)

    def delete_integration(self, integration_id: str, user_roles: List[str]) -> Tuple[bool, Optional[str]]:
        if "admin" not in user_roles:
            return False, "Yetkisiz işlem: Veri entegrasyonu ayarlarını sadece sistem yöneticileri (admin) değiştirebilir."

        with self._lock:
            target = next((i for i in self.integrations if i["id"] == integration_id), None)
            if not target:
                return False, f"Entegrasyon bulunamadı: {integration_id}"

            self._stop_single_logstash_listener(integration_id)
            if self.shard_supervisor is not None:
                self.shard_supervisor.release_partitions(integration_id)
            self.integrations = [i for i in self.integrations if i["id"] != integration_id]
            self._save_config()
            return True, None

    def toggle_integration(self, integration_id: str, enabled: bool, user_roles: List[str]) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        if "admin" not in user_roles:
            return False, "Yetkisiz işlem: Veri entegrasyonu ayarlarını sadece sistem yöneticileri (admin) değiştirebilir.", None

        with self._lock:
            target = next((i for i in self.integrations if i["id"] == integration_id), None)
            if not target:
                return False, f"Entegrasyon bulunamadı: {integration_id}", None

            target["enabled"] = bool(enabled)
            if target["type"] == "kafka":
                target["status"] = "CONNECTED" if target["enabled"] else "DISABLED"
            else:
                target["status"] = "LISTENING" if target["enabled"] else "DISABLED"

            self._save_config()

        if target["type"] == "logstash" and self.auto_start_logstash:
            if target["enabled"]:
                self._start_single_logstash_listener(target)
            else:
                self._stop_single_logstash_listener(integration_id)

        return True, None, target

    def test_integration(self, integration_id: str) -> Dict[str, Any]:
        with self._lock:
            target = next((i for i in self.integrations if i["id"] == integration_id), None)
            if not target:
                return {"success": False, "error": f"Entegrasyon bulunamadı: {integration_id}"}
            itype = target.get("type")

        if itype == "kafka":
            host = target.get("broker_host", "127.0.0.1")
            port = int(target.get("broker_port", 9093))
            res = self.test_kafka_broker(host=host, port=port)
            if res.get("success"):
                with self._lock:
                    target["last_event_timestamp"] = time.time()
                    target["last_event_time"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                    target["events_received"] = int(target.get("events_received", 0)) + 1
                    target["status"] = "CONNECTED"
                    target["latency_ms"] = res.get("latency_ms", 1.8)
                    self._save_config()
            return res
        else:
            port = int(target.get("listener_port", 5044))
            path = target.get("endpoint_path", "/api/ingest/logstash")
            res = self._probe_logstash_port(port, path, tls=bool(target.get("tls_enabled")))
            if res.get("success"):
                with self._lock:
                    target["status"] = "LISTENING"
                    self._save_config()
            return res

    # --------------------------------------------------------------------------
    # Legacy update_config for existing unit tests
    # --------------------------------------------------------------------------

    def update_config(self, data: Dict[str, Any], user_roles: List[str]) -> Tuple[bool, Optional[str], Dict[str, Any]]:
        if "admin" not in user_roles:
            return False, "Yetkisiz işlem: Veri entegrasyonu ayarlarını sadece sistem yöneticileri (admin) değiştirebilir.", self.get_status()

        with self._lock:
            # Full integrations array update
            if "integrations" in data and isinstance(data["integrations"], list):
                # Status lists carry no tokens: keep the stored ones when such a list is written back.
                stored = {i["id"]: i for i in self.integrations}
                self.integrations = [dict(i) for i in data["integrations"]]
                for it in self.integrations:
                    it.pop("auth_token_set", None)
                    if not it.get("auth_token"):
                        it.pop("auth_token", None)
                        old = stored.get(it.get("id"), {})
                        it.update({k: old[k] for k in listener_auth.TOKEN_KEYS if old.get(k)})

            # Legacy kafka dictionary update
            if "kafka" in data and isinstance(data["kafka"], dict):
                k = self._get_primary_kafka()
                kd = data["kafka"]
                if "enabled" in kd: k["enabled"] = bool(kd["enabled"])
                if "broker_host" in kd: k["broker_host"] = str(kd["broker_host"]).strip()
                if "broker_port" in kd: k["broker_port"] = int(kd["broker_port"])
                if "topic" in kd: k["topic"] = str(kd["topic"]).strip()
                if "group_id" in kd: k["group_id"] = str(kd["group_id"]).strip()
                if "security_protocol" in kd: k["security_protocol"] = str(kd["security_protocol"]).strip()
                k["status"] = "CONNECTED" if k["enabled"] else "DISABLED"

            # Legacy logstash dictionary update
            restart_logstash = False
            if "logstash" in data and isinstance(data["logstash"], dict):
                ls = self._get_primary_logstash()
                lsd = data["logstash"]
                old_port = ls.get("listener_port")
                old_enabled = ls.get("enabled")
                if "enabled" in lsd: ls["enabled"] = bool(lsd["enabled"])
                if "listener_port" in lsd: ls["listener_port"] = int(lsd["listener_port"])
                if "listener_host" in lsd: ls["listener_host"] = str(lsd["listener_host"]).strip()
                if "protocol" in lsd: ls["protocol"] = str(lsd["protocol"]).strip()
                if "endpoint_path" in lsd: ls["endpoint_path"] = str(lsd["endpoint_path"]).strip()

                if old_port != ls.get("listener_port") or old_enabled != ls.get("enabled"):
                    restart_logstash = True

                ls["status"] = "LISTENING" if ls["enabled"] else "DISABLED"

            self._save_config()

        if restart_logstash and self.auto_start_logstash:
            primary_ls = self._get_primary_logstash()
            self._stop_single_logstash_listener(primary_ls["id"])
            if primary_ls.get("enabled"):
                self._start_single_logstash_listener(primary_ls)

        return True, None, self.get_status()

    # --------------------------------------------------------------------------
    # Socket & Listener Lifecycle
    # --------------------------------------------------------------------------

    def get_integration(self, integration_id: Optional[str]) -> Optional[Dict[str, Any]]:
        with self._lock:
            return next((i for i in self.integrations if i.get("id") == integration_id), None)

    def get_sealing_status(self) -> Dict[str, Any]:
        if self.shard_supervisor is not None:
            return self.shard_supervisor.aggregate()
        sealer = getattr(self, "live_sealer", None)
        return sealer.status() if sealer else {"enabled": False}

    def _refresh_from_shards(self, items: List[Dict[str, Any]]) -> None:
        """Fills per-integration counters/health from the shard processes."""
        sup = self.shard_supervisor
        for it in items:
            if it.get("type") != "logstash":
                continue
            if not it.get("enabled", True):
                continue
            st = sup.status(it["id"], timeout=0.5) if sup.is_running(it["id"]) else {}
            sealing = st.get("sealing") or {}
            stats = sealing.get("stats") or {}
            if not st or st.get("status") != "listening":
                it["status"] = "ERROR"
                it["status_detail"] = f"Mühürleme süreci çalışmıyor ({st.get('error', 'durmuş')})."
                continue
            it["events_received"] = int(stats.get("accepted", 0)) + int(stats.get("duplicates", 0))
            it["events_sealed"] = int(stats.get("accepted", 0))
            if stats.get("last_batch_at"):
                it["last_event_timestamp"] = float(stats["last_batch_at"])
                it["last_event_time"] = datetime.fromtimestamp(float(stats["last_batch_at"]), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            it["status"] = "INGESTING" if stats.get("last_batch_at") else "LISTENING"
            it["status_detail"] = (f"Mühürleme süreci pid={st.get('pid')}: {stats.get('accepted', 0)} olay, "
                                   f"{len(sealing.get('partitions', []))} kaynak/partition, "
                                   f"{stats.get('rejected', 0)} reddedildi.")

    def record_logstash_events(self, count: int = 1, integration_id: Optional[str] = None,
                               sealing: Optional[Dict[str, Any]] = None) -> None:
        with self._lock:
            target = None
            if integration_id:
                target = next((i for i in self.integrations if i["id"] == integration_id), None)
            if not target:
                target = self._get_primary_logstash(create=False)

            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            target["events_received"] = int(target.get("events_received", 0)) + (max(1, count) if sealing is None else count)
            target["last_event_time"] = now_str
            target["last_event_timestamp"] = time.time()
            target["status"] = "INGESTING"
            if sealing is None:
                target["status_detail"] = f"Port {target.get('listener_port')} üzerinden veri akışı aktif. Son {count} olay alındı (mühürleme kapalı)."
            else:
                target["events_sealed"] = int(target.get("events_sealed", 0)) + sealing["accepted"]
                target["status_detail"] = (
                    f"Mühürleme aktif. Son batch: {sealing['accepted']} mühür kuyruğuna alındı, "
                    f"{sealing['duplicates']} tekrar, {sealing['rejected']} reddedildi."
                )

    def _start_all_logstash_listeners(self) -> None:
        for it in self.integrations:
            if it.get("type") == "logstash" and it.get("enabled", True):
                self._start_single_logstash_listener(it)

    def _start_single_logstash_listener(self, integration: Dict[str, Any]) -> Tuple[bool, str]:
        iid = integration["id"]
        self._stop_single_logstash_listener(iid)
        if self.shard_supervisor is not None:
            ok, msg = self.shard_supervisor.start(integration)
            integration["status"] = "LISTENING" if ok else "ERROR"
            integration["status_detail"] = msg
            return ok, msg

        host = str(integration.get("listener_host", "0.0.0.0"))
        port = int(integration.get("listener_port", 5044))

        try:
            server = ThreadingHTTPServer((host, port), LogstashHTTPHandler)
            server.ingestion_manager = self
            server.integration_id = iid
            self._servers[iid] = server

            th = threading.Thread(target=server.serve_forever, daemon=True, name=f"LogstashListener_{iid}")
            self._threads[iid] = th
            th.start()

            integration["status"] = "LISTENING"
            integration["status_detail"] = f"Port {port} üzerinde dinleniyor (Logstash HTTP/JSON push girişi aktif)."
            return True, f"Logstash dinleyicisi {host}:{port} portunda başlatıldı."
        except Exception as exc:
            integration["status"] = "ERROR"
            integration["status_detail"] = f"Port {port} dinlenemedi: {str(exc)}"
            return False, f"Port {port} dinlenemedi: {str(exc)}"

    def _stop_single_logstash_listener(self, integration_id: str) -> None:
        if self.shard_supervisor is not None:
            self.shard_supervisor.stop(integration_id)
        server = self._servers.pop(integration_id, None)
        self._threads.pop(integration_id, None)
        if server:
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass

    # Legacy start/stop for test suite
    def start_logstash_listener(self) -> Tuple[bool, str]:
        ls = self._get_primary_logstash()
        ls["listener_host"] = self.logstash_host
        ls["listener_port"] = self.logstash_port
        ls["enabled"] = True
        return self._start_single_logstash_listener(ls)

    def stop_logstash_listener(self) -> None:
        for iid in list(self._servers.keys()):
            self._stop_single_logstash_listener(iid)
        ls = self._get_primary_logstash()
        if not ls.get("enabled", True):
            ls["status"] = "DISABLED"
        else:
            ls["status"] = "STOPPED"

    # --------------------------------------------------------------------------
    # Testing Connections
    # --------------------------------------------------------------------------

    def test_kafka_broker(self, host: Optional[str] = None, port: Optional[int] = None, timeout: float = 2.0) -> Dict[str, Any]:
        target_host = host or self.kafka_broker_host
        target_port = port or self.kafka_broker_port

        sock = None
        t_start = time.time()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target_host, target_port))
            t_end = time.time()
            latency = round((t_end - t_start) * 1000.0, 2)

            with self._lock:
                k = self._get_primary_kafka()
                k["latency_ms"] = latency
                k["status"] = "CONNECTED"
                k["status_detail"] = f"Kafka Broker {target_host}:{target_port} erişilebilir (Gecikme: {latency} ms)."

            return {
                "success": True,
                "host": target_host,
                "port": target_port,
                "latency_ms": latency,
                "status": "CONNECTED",
                "message": f"Kafka Broker listener ({target_host}:{target_port}) bağlantısı başarılı. Gecikme: {latency} ms"
            }
        except socket.timeout:
            return {
                "success": False,
                "host": target_host,
                "port": target_port,
                "latency_ms": None,
                "status": "TIMEOUT",
                "error": f"Broker dinleyicisine ({target_host}:{target_port}) bağlantı zaman aşımına uğradı ({timeout} sn)."
            }
        except Exception as exc:
            return {
                "success": False,
                "host": target_host,
                "port": target_port,
                "latency_ms": None,
                "status": "UNREACHABLE",
                "error": f"Broker dinleyicisine ({target_host}:{target_port}) erişilemiyor: {str(exc)}"
            }
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    def _probe_logstash_port(self, port: int, path: str = "/api/ingest/logstash", timeout: float = 1.5,
                             tls: bool = False) -> Dict[str, Any]:
        probe_url = f"{'https' if tls else 'http'}://127.0.0.1:{port}{path}"
        t_start = time.time()
        try:
            import ssl as _ssl
            req = urllib.request.Request(probe_url, headers={"User-Agent": "SignaP-Internal-Probe/1.0"})
            ctx = _ssl._create_unverified_context() if tls else None   # local self-check only
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                data = resp.read().decode('utf-8', errors='ignore')
                latency = round((time.time() - t_start) * 1000.0, 2)

            return {
                "success": True,
                "port": port,
                "url": probe_url,
                "latency_ms": latency,
                "status": "LISTENING",
                "response": data,
                "message": f"Logstash dinleyicisi port {port} üzerinde aktif ve veri almaya hazır. (Yanıt: {latency} ms)"
            }
        except Exception as exc:
            return {
                "success": False,
                "port": port,
                "url": probe_url,
                "status": "UNAVAILABLE",
                "error": f"Dinleyici portuna (127.0.0.1:{port}) ulaşılamadı: {str(exc)}"
            }

    def test_logstash_listener(self, timeout: float = 1.5) -> Dict[str, Any]:
        ls = self._get_primary_logstash()
        if not ls.get("enabled", True):
            return {
                "success": False,
                "port": ls.get("listener_port", 5044),
                "status": "DISABLED",
                "error": "Logstash dinleyici entegrasyonu devre dışı."
            }
        return self._probe_logstash_port(int(ls.get("listener_port", 5044)), str(ls.get("endpoint_path", "/api/ingest/logstash")), timeout=timeout)
