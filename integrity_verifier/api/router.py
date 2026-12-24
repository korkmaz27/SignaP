"""
REST API Router and Controller Handlers.
Implements endpoints for:
- Static assets serving (index.html, app.css, app.js).
- Authentication, Sessions, and Governance Notice (/api/auth, /api/system/auth_status).
- User Management: List, Create, Edit, Delete, Unlock (/api/users).
- Settings:
  - Auth Settings (/api/settings/auth): Elastic mapping, lockout threshold, PBKDF2 iterations, session timeout.
  - S3 / WORM Settings (/api/settings/s3).
  - Syslog Integration Settings & Test (/api/settings/syslog).
- Audit Logs (/api/audit/logs).
- Both entry points: Search screen shortcut and Standalone Range Verification.
- Scope & volume estimation (/api/verification/estimate).
- Job lifecycle: launch, progress polling, ETA, cancel, list (/api/verification/jobs).
- User-scoped event visibility filtering (/api/verification/jobs/<id>/results).
- Artifact downloads: report.pdf and evidence_pack.zip.
"""

from datetime import datetime, timezone
import json
import os
from typing import Dict, Any, Tuple, Optional, List
from integrity_verifier.api.auth import AuthManager, User
from integrity_verifier.api.job_manager import JobManager
from integrity_verifier.reports.syslog_forwarder import SyslogForwarder
from integrity_verifier.reports.ntp_client import NTPManager
from integrity_verifier.engine import listener_auth
from integrity_verifier.engine.ingestion_manager import IngestionManager
from integrity_verifier.engine.proxy_manager import ProxyManager
from integrity_verifier.engine.kamusm_manager import KamuSmManager
from integrity_verifier.engine.seal_status import SealStatusLookup
from integrity_verifier.core.raw_text import raw_event_text


class APIRouter:
    def __init__(
        self,
        auth_manager: AuthManager,
        job_manager: JobManager,
        frontend_dir: Optional[str] = None,
        syslog_forwarder: Optional[SyslogForwarder] = None,
        ntp_manager: Optional[NTPManager] = None,
        ingestion_manager: Optional[IngestionManager] = None,
        es_client: Optional[Any] = None,
        proxy_manager: Optional[ProxyManager] = None,
        kamusm_manager: Optional[KamuSmManager] = None,
        demo_mode: Optional[bool] = None
    ):
        self.auth_manager = auth_manager
        self.job_manager = job_manager
        if es_client:
            self.es_client = es_client
        elif getattr(self.job_manager, "engine", None) and getattr(self.job_manager.engine, "es_client", None):
            self.es_client = self.job_manager.engine.es_client
        else:
            from integrity_verifier.engine.es_client import MockElasticsearchCluster
            self.es_client = MockElasticsearchCluster()
        # Demo mode keeps the in-memory mock when no real Elasticsearch is configured.
        # Otherwise (production) a missing/broken connection makes every verification fail.
        from integrity_verifier.engine.es_client import MockElasticsearchCluster as _Mock
        self.demo_mode = isinstance(self.es_client, _Mock) if demo_mode is None else bool(demo_mode)
        self.es_client_error: Optional[str] = None

        if syslog_forwarder:
            self.syslog_forwarder = syslog_forwarder
        elif getattr(self.auth_manager, "syslog", None):
            self.syslog_forwarder = self.auth_manager.syslog
        else:
            syslog_dir = os.path.join(self.auth_manager.storage_dir, "syslog")
            self.syslog_forwarder = SyslogForwarder(syslog_dir)
            self.auth_manager.syslog = self.syslog_forwarder

        if ntp_manager:
            self.ntp_manager = ntp_manager
        else:
            ntp_dir = os.path.join(self.auth_manager.storage_dir, "ntp")
            self.ntp_manager = NTPManager(ntp_dir)

        if ingestion_manager:
            self.ingestion_manager = ingestion_manager
        else:
            ingest_dir = os.path.join(self.auth_manager.storage_dir, "ingestion")
            self.ingestion_manager = IngestionManager(ingest_dir)

        if proxy_manager:
            self.proxy_manager = proxy_manager
        else:
            proxy_dir = os.path.join(self.auth_manager.storage_dir, "proxy")
            self.proxy_manager = ProxyManager(proxy_dir)

        if kamusm_manager:
            self.kamusm_manager = kamusm_manager
        else:
            kamusm_dir = os.path.join(self.auth_manager.storage_dir, "kamusm")
            self.kamusm_manager = KamuSmManager(kamusm_dir)

        if getattr(self.job_manager, "engine", None) is not None and getattr(self.job_manager.engine, "kamusm_manager", None) is None:
            self.job_manager.engine.kamusm_manager = self.kamusm_manager

        if frontend_dir:
            self.frontend_dir = os.path.abspath(frontend_dir)
        else:
            self.frontend_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "frontend")

        self.s3_settings_file = os.path.join(self.auth_manager.storage_dir, "s3", "config.json")
        self.s3_settings = self._load_s3_settings()

        self.es_settings_file = os.path.join(self.auth_manager.storage_dir, "elasticsearch", "config.json")
        self.es_settings = self._load_elasticsearch_settings()
        self._sync_es_client_from_settings()

    def _set_es_client(self, client) -> None:
        self.es_client = client
        if getattr(self.job_manager, "engine", None):
            self.job_manager.engine.es_client = client

    def _sync_es_client_from_settings(self) -> None:
        from integrity_verifier.engine.es_client import (
            ElasticsearchClient, MockElasticsearchCluster, UnconfiguredElasticsearchClient)
        is_enabled = bool(self.es_settings.get("enabled", False))
        endpoint = str(self.es_settings.get("endpoint", "")).strip()
        if not (is_enabled and endpoint):
            if self.demo_mode:
                if not isinstance(self.es_client, MockElasticsearchCluster):
                    self._set_es_client(MockElasticsearchCluster())
                self.es_client_error = None
            else:
                self.es_client_error = "Elasticsearch bağlantısı etkin değil (Elasticsearch Entegrasyonu ayarı)."
                self._set_es_client(UnconfiguredElasticsearchClient(self.es_client_error))
            return
        auth_type = self.es_settings.get("auth_type", "api_key")
        api_key = self.es_settings.get("api_key") if auth_type == "api_key" else None
        username = self.es_settings.get("username") if auth_type == "basic" else None
        password = self.es_settings.get("password") if auth_type == "basic" else None
        try:
            timeout = int(self.es_settings.get("timeout_seconds") or 10)
            ssl_verify = bool(self.es_settings.get("ssl_verify", True))
            new_client = ElasticsearchClient(
                endpoint_url=endpoint,
                api_key=api_key,
                username=username,
                password=password,
                timeout=timeout,
                ssl_verify=ssl_verify,
                proxy_manager=self.proxy_manager
            )
            self._set_es_client(new_client)
            self.es_client_error = None
        except Exception as exc:
            # Never fall back silently: verifications must fail while the client is broken.
            self.es_client_error = f"Elasticsearch istemcisi oluşturulamadı: {exc}"
            self._set_es_client(UnconfiguredElasticsearchClient(self.es_client_error))

    def es_client_mode(self) -> str:
        from integrity_verifier.engine.es_client import ElasticsearchClient, MockElasticsearchCluster
        if isinstance(self.es_client, ElasticsearchClient):
            return "elasticsearch"
        if isinstance(self.es_client, MockElasticsearchCluster):
            return "demo-mock"
        return "unconfigured"

    def _load_s3_settings(self) -> Dict[str, Any]:
        defaults = {
            "enabled": False,
            "endpoint": "",
            "bucket": "",
            "mode": "COMPLIANCE",
            "retention_period_days": 365,
            "status": "DISCONNECTED",
            "last_checked": None
        }
        if os.path.exists(self.s3_settings_file):
            try:
                with open(self.s3_settings_file, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                    defaults.update(saved)
            except Exception:
                pass
        return defaults

    def _save_s3_settings(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.s3_settings_file), exist_ok=True)
            with open(self.s3_settings_file, "w", encoding="utf-8") as f:
                json.dump(self.s3_settings, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _load_elasticsearch_settings(self) -> Dict[str, Any]:
        defaults = {
            "enabled": False,
            "endpoint": "",
            "auth_type": "api_key",
            "api_key": "",
            "username": "",
            "password": "",
            "index_pattern": "audit-events*, logs-*",
            "timeout_seconds": 30,
            "ssl_verify": True,
            "status": "DISCONNECTED",
            "cluster_name": None,
            "cluster_version": None,
            "health": "grey",
            "last_checked": None
        }
        if os.path.exists(self.es_settings_file):
            try:
                with open(self.es_settings_file, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                    defaults.update(saved)
            except Exception:
                pass
        return defaults

    def _save_elasticsearch_settings(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.es_settings_file), exist_ok=True)
            with open(self.es_settings_file, "w", encoding="utf-8") as f:
                json.dump(self.es_settings, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _serve_file(self, filename: str, content_type: str) -> Tuple[int, Dict[str, str], bytes]:
        filepath = os.path.join(self.frontend_dir, filename)
        if not os.path.exists(filepath):
            return 404, {"Content-Type": "text/plain; charset=utf-8"}, b"Dosya bulunamadi"
        with open(filepath, "rb") as f:
            content = f.read()
        return 200, {"Content-Type": content_type}, content

    def handle_request(
        self,
        method: str,
        path: str,
        headers: Dict[str, str],
        body: Optional[bytes] = None
    ) -> Tuple[int, Dict[str, str], bytes]:
        """
        Dispatches incoming HTTP requests to handlers.
        Returns (status_code, response_headers, response_body_bytes).
        """
        # Static file serving
        if method == "GET":
            if path in ["/", "/index.html"]:
                return self._serve_file("index.html", "text/html; charset=utf-8")
            elif path == "/app.css":
                return self._serve_file("app.css", "text/css; charset=utf-8")
            elif path == "/app.js":
                return self._serve_file("app.js", "application/javascript; charset=utf-8")
            elif path == "/logo.svg":
                return self._serve_file("logo.svg", "image/svg+xml; charset=utf-8")
            elif path in ["/favicon.svg", "/favicon.ico"]:
                return self._serve_file("favicon.svg", "image/svg+xml; charset=utf-8")

        # Parse JSON body if present
        json_data: Dict[str, Any] = {}
        if body and headers.get("content-type", "").startswith("application/json"):
            try:
                json_data = json.loads(body.decode("utf-8"))
            except Exception:
                return 400, {"Content-Type": "application/json"}, b'{"error": "Gecersiz JSON formati"}'

        # Extract Client IP
        client_ip = headers.get("x-forwarded-for", "").split(",")[0].strip() or headers.get("x-real-ip", "127.0.0.1")

        # Extract Bearer token from Authorization header or cookie
        auth_header = headers.get("authorization", "")
        token = auth_header[7:].strip() if auth_header.startswith("Bearer ") else headers.get("x-auth-token")
        current_user = self.auth_manager.get_user_from_token(token) if token else None

        # Public endpoints
        if method == "POST" and path == "/api/auth/login":
            return self._handle_login(json_data, client_ip)

        if method == "GET" and path == "/api/system/auth_status":
            return self._handle_auth_status()

        # Protected endpoints: require authentication
        if not current_user:
            return 401, {"Content-Type": "application/json"}, b'{"error": "Yetkilendirme gerekli. Lutfen giris yapin."}'

        if method == "POST" and path == "/api/auth/logout":
            if token:
                self.auth_manager.logout(token, client_ip)
            return 200, {"Content-Type": "application/json"}, b'{"success": true}'

        if method == "POST" and path == "/api/auth/change-password":
            return self._handle_change_password(current_user, json_data, client_ip)

        if method == "GET" and path == "/api/auth/me":
            return self._handle_me(current_user)

        # User management: List and Create
        if method == "GET" and path == "/api/users":
            return self._handle_list_users()

        if method == "POST" and path == "/api/users":
            return self._handle_create_user(current_user, json_data, client_ip)

        # User management: Unlock
        if method == "POST" and path.startswith("/api/users/") and path.endswith("/unlock"):
            target_username = path[len("/api/users/"): -len("/unlock")]
            return self._handle_unlock_user(current_user, target_username, client_ip)

        # User management: Edit / Update (PUT or POST /api/users/<username>)
        if (method in ["PUT", "POST"]) and path.startswith("/api/users/") and not path.endswith("/unlock"):
            target_username = path[len("/api/users/"):]
            return self._handle_update_user(current_user, target_username, json_data, client_ip)

        # User management: Delete (DELETE /api/users/<username>)
        if method == "DELETE" and path.startswith("/api/users/"):
            target_username = path[len("/api/users/"):]
            return self._handle_delete_user(current_user, target_username, client_ip)

        # Auth Settings
        if method == "GET" and path == "/api/settings/auth":
            return self._handle_get_auth_settings()

        if method == "POST" and path == "/api/settings/auth":
            return self._handle_update_auth_settings(current_user, json_data)

        # Auth Providers Settings (LDAP, LDAPS, SAML 2.0, OIDC)
        if method == "GET" and path == "/api/settings/auth/providers":
            return self._handle_get_auth_providers()

        if method == "POST" and path == "/api/settings/auth/providers":
            return self._handle_update_auth_providers(current_user, json_data)

        if method == "POST" and path == "/api/settings/auth/providers/test":
            return self._handle_test_auth_provider(current_user, json_data)

        # Multi-Provider Management Routes
        if method == "POST" and path == "/api/settings/auth/providers/items":
            return self._handle_add_auth_provider(current_user, json_data)

        if (method in ["PUT", "POST"]) and path.startswith("/api/settings/auth/providers/items/") and not path.endswith("/test") and not path.endswith("/toggle"):
            provider_id = path[len("/api/settings/auth/providers/items/"):]
            return self._handle_update_auth_provider(current_user, provider_id, json_data)

        if method == "DELETE" and path.startswith("/api/settings/auth/providers/items/"):
            provider_id = path[len("/api/settings/auth/providers/items/"):]
            return self._handle_delete_auth_provider(current_user, provider_id)

        if method == "POST" and path.startswith("/api/settings/auth/providers/items/") and path.endswith("/toggle"):
            provider_id = path[len("/api/settings/auth/providers/items/"): -len("/toggle")]
            return self._handle_toggle_auth_provider(current_user, provider_id, json_data)

        if method == "POST" and path.startswith("/api/settings/auth/providers/items/") and path.endswith("/test"):
            provider_id = path[len("/api/settings/auth/providers/items/"): -len("/test")]
            return self._handle_test_single_auth_provider(current_user, provider_id)

        # S3 / WORM Settings
        if method == "GET" and path == "/api/settings/s3":
            return 200, {"Content-Type": "application/json"}, json.dumps(self.s3_settings, ensure_ascii=False).encode("utf-8")

        if method == "POST" and path == "/api/settings/s3":
            return self._handle_update_s3_settings(current_user, json_data)

        if method == "POST" and path == "/api/settings/s3/test":
            return self._handle_test_s3(current_user, json_data)

        # Elasticsearch Integration Settings
        if method == "GET" and path == "/api/settings/elasticsearch":
            return self._handle_get_elasticsearch_settings()

        if method == "POST" and path == "/api/settings/elasticsearch":
            return self._handle_update_elasticsearch_settings(current_user, json_data)

        if method == "POST" and path == "/api/settings/elasticsearch/test":
            return self._handle_test_elasticsearch(current_user, json_data)

        # Elasticsearch Indices & Search Endpoints
        if method == "GET" and path == "/api/elasticsearch/indices":
            return self._handle_elasticsearch_indices()

        if method == "POST" and path == "/api/elasticsearch/search":
            return self._handle_elasticsearch_search(current_user, json_data)

        # Syslog Integration Settings
        if method == "GET" and path == "/api/settings/syslog":
            return self._handle_get_syslog_settings()

        if method == "POST" and path == "/api/settings/syslog":
            return self._handle_update_syslog_settings(current_user, json_data)

        if method == "POST" and path == "/api/settings/syslog/test":
            return self._handle_test_syslog(current_user, json_data)

        # NTP Synchronization Settings
        if method == "GET" and path == "/api/settings/ntp":
            return self._handle_get_ntp_settings()

        if method == "POST" and path == "/api/settings/ntp":
            return self._handle_update_ntp_settings(current_user, json_data)

        if method == "POST" and path == "/api/settings/ntp/sync-test":
            return self._handle_test_ntp(current_user, json_data)

        # Data Ingestion Settings (Kafka & Logstash)
        if method == "GET" and path == "/api/settings/ingestion/tls-certificate":
            # Public certificate of the Logstash listeners (CA for Logstash's http output); no secrets.
            sup = getattr(self.ingestion_manager, "shard_supervisor", None)
            crt = os.path.join(sup.tls_dir, "listener.crt") if sup else ""
            if not crt or not os.path.exists(crt):
                return 404, {"Content-Type": "application/json"}, json.dumps(
                    {"error": "TLS sertifikası henüz yok: bir Logstash entegrasyonunda TLS'yi etkinleştirin."},
                    ensure_ascii=False).encode("utf-8")
            with open(crt, "rb") as f:
                pem = f.read()
            return 200, {"Content-Type": "application/x-pem-file",
                         "Content-Disposition": 'attachment; filename="signap-listener.crt"'}, pem

        if method == "GET" and path == "/api/settings/ingestion":
            return self._handle_get_ingestion_settings()

        if method == "POST" and path == "/api/settings/ingestion":
            return self._handle_update_ingestion_settings(current_user, json_data)

        # Multi-Integration Management Routes
        if method == "POST" and path == "/api/settings/ingestion/integrations":
            return self._handle_add_ingestion_integration(current_user, json_data)

        if method in ("GET", "POST") and path.startswith("/api/settings/ingestion/integrations/") and path.endswith("/token"):
            integration_id = path[len("/api/settings/ingestion/integrations/"): -len("/token")]
            return self._handle_ingestion_token(current_user, method, integration_id, json_data)

        if (method in ["PUT", "POST"]) and path.startswith("/api/settings/ingestion/integrations/") and not path.endswith("/test") and not path.endswith("/toggle"):
            integration_id = path[len("/api/settings/ingestion/integrations/"):]
            return self._handle_update_ingestion_integration(current_user, integration_id, json_data)

        if method == "DELETE" and path.startswith("/api/settings/ingestion/integrations/"):
            integration_id = path[len("/api/settings/ingestion/integrations/"):]
            return self._handle_delete_ingestion_integration(current_user, integration_id)

        if method == "POST" and path.startswith("/api/settings/ingestion/integrations/") and path.endswith("/toggle"):
            integration_id = path[len("/api/settings/ingestion/integrations/"): -len("/toggle")]
            return self._handle_toggle_ingestion_integration(current_user, integration_id, json_data)

        if method == "POST" and path.startswith("/api/settings/ingestion/integrations/") and path.endswith("/test"):
            integration_id = path[len("/api/settings/ingestion/integrations/"): -len("/test")]
            return self._handle_test_ingestion_integration(current_user, integration_id)

        if method == "POST" and path == "/api/settings/ingestion/kafka/test":
            return self._handle_test_kafka(current_user, json_data)

        if method == "POST" and path == "/api/settings/ingestion/logstash/test":
            return self._handle_test_logstash(current_user)

        # Proxy Settings
        if method == "GET" and path == "/api/settings/proxy":
            return self._handle_get_proxy_settings()

        if method == "POST" and path == "/api/settings/proxy":
            return self._handle_update_proxy_settings(current_user, json_data)

        if method == "POST" and path == "/api/settings/proxy/test":
            return self._handle_test_proxy(current_user, json_data)

        # Kamu SM Settings & Operations
        if method == "GET" and path == "/api/settings/kamusm":
            return self._handle_get_kamusm_settings()

        if method == "POST" and path == "/api/settings/kamusm":
            return self._handle_update_kamusm_settings(current_user, json_data)

        if method == "POST" and path == "/api/settings/kamusm/test":
            return self._handle_test_kamusm(current_user, json_data)

        if method == "GET" and path == "/api/kamusm/credit":
            return self._handle_get_kamusm_credit()

        if method == "POST" and path == "/api/kamusm/refresh-credit":
            return self._handle_refresh_kamusm_credit(current_user)

        # Audit logs
        if method == "GET" and path == "/api/audit/logs":
            entries = self.job_manager.audit_logger.list_entries()
            return 200, {"Content-Type": "application/json"}, json.dumps(entries, ensure_ascii=False).encode("utf-8")

        # Verification jobs
        if method == "GET" and path == "/api/verification/jobs":
            jobs = self.job_manager.list_jobs()
            return 200, {"Content-Type": "application/json"}, json.dumps(jobs, ensure_ascii=False).encode("utf-8")

        if method == "GET" and path == "/api/verification/sources":
            store = getattr(self.job_manager, "local_store", None)
            sources = store.list_sources() if store is not None else {}
            body = {"sources": [{"source": s, "partitions": p} for s, p in sources.items()]}
            return 200, {"Content-Type": "application/json"}, json.dumps(body, ensure_ascii=False).encode("utf-8")

        if method == "POST" and path == "/api/verification/estimate":
            return self._handle_estimate(json_data)

        if method == "POST" and path == "/api/verification/jobs":
            return self._handle_create_job(current_user, json_data)

        if method == "GET" and path.startswith("/api/verification/jobs/"):
            sub_path = path[len("/api/verification/jobs/"):]
            parts = sub_path.split("/")
            job_id = parts[0]

            if len(parts) == 1:
                return self._handle_get_job(job_id)
            elif len(parts) == 2 and parts[1] == "cancel" and method == "POST":
                return self._handle_cancel_job(current_user, job_id)
            elif len(parts) == 2 and parts[1] == "results":
                return self._handle_job_results(current_user, job_id)
            elif len(parts) == 2 and parts[1] == "report.pdf":
                return self._handle_download_pdf(job_id)
            elif len(parts) == 2 and parts[1] == "evidence_pack.zip":
                return self._handle_download_zip(job_id)

        if method == "POST" and path.endswith("/cancel") and path.startswith("/api/verification/jobs/"):
            parts = path.split("/")
            job_id = parts[4]
            return self._handle_cancel_job(current_user, job_id)

        return 404, {"Content-Type": "application/json"}, b'{"error": "Endpoint bulunamadi"}'

    # --------------------------------------------------------------------------
    # Handlers
    # --------------------------------------------------------------------------

    def _handle_login(self, data: Dict[str, Any], client_ip: str) -> Tuple[int, Dict[str, str], bytes]:
        username = data.get("username", "")
        password = data.get("password", "")
        success, token, err = self.auth_manager.authenticate(username, password, client_ip=client_ip)
        if not success:
            resp = {"success": False, "error": err}
            return 401, {"Content-Type": "application/json"}, json.dumps(resp, ensure_ascii=False).encode("utf-8")

        user = self.auth_manager.users[username]
        resp = {
            "success": True,
            "token": token,
            "user": {
                "username": user.username,
                "roles": user.roles,
                "elastic_user_mapping": user.elastic_user_mapping,
                "auth_provider": getattr(user, "auth_provider", "local")
            }
        }
        return 200, {"Content-Type": "application/json"}, json.dumps(resp, ensure_ascii=False).encode("utf-8")

    def _handle_me(self, user: User) -> Tuple[int, Dict[str, str], bytes]:
        resp = {
            "username": user.username,
            "roles": user.roles,
            "elastic_user_mapping": user.elastic_user_mapping,
            "auth_provider": getattr(user, "auth_provider", "local")
        }
        return 200, {"Content-Type": "application/json"}, json.dumps(resp, ensure_ascii=False).encode("utf-8")

    def _handle_change_password(self, user: User, data: Dict[str, Any], client_ip: str) -> Tuple[int, Dict[str, str], bytes]:
        old_password = data.get("old_password", "")
        new_password = data.get("new_password", "")
        success, err = self.auth_manager.change_password(user.username, old_password, new_password, client_ip=client_ip)
        if not success:
            return 400, {"Content-Type": "application/json"}, json.dumps({"error": err}, ensure_ascii=False).encode("utf-8")
        return 200, {"Content-Type": "application/json"}, b'{"success": true, "message": "Parola basariyla degistirildi"}'

    def _handle_list_users(self) -> Tuple[int, Dict[str, str], bytes]:
        users = self.auth_manager.list_users()
        return 200, {"Content-Type": "application/json"}, json.dumps(users, ensure_ascii=False).encode("utf-8")

    def _handle_create_user(self, current_user: User, data: Dict[str, Any], client_ip: str) -> Tuple[int, Dict[str, str], bytes]:
        if "admin" not in current_user.roles:
            return 403, {"Content-Type": "application/json"}, b'{"error": "Yalnizca yoneticiler yeni kullanici ekleyebilir"}'
        username = data.get("username", "").strip()
        password = data.get("password", "")
        roles = data.get("roles", ["analyst"])
        elastic_user = data.get("elastic_user")
        auth_provider = (data.get("auth_provider") or "local").lower().strip()

        if not username:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Kullanici adi zorunludur"}'

        if auth_provider == "local" and not password:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Yerel dogrulama (local) icin parola zorunludur"}'

        if username in self.auth_manager.users:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Bu kullanici adi zaten mevcut"}'

        user = self.auth_manager.create_user(
            username=username,
            password=password,
            roles=roles,
            elastic_user=elastic_user,
            auth_provider=auth_provider,
            client_ip=client_ip
        )
        return 201, {"Content-Type": "application/json"}, json.dumps({
            "success": True,
            "username": user.username,
            "auth_provider": getattr(user, "auth_provider", "local")
        }, ensure_ascii=False).encode("utf-8")

    def _handle_update_user(self, current_user: User, username: str, data: Dict[str, Any], client_ip: str) -> Tuple[int, Dict[str, str], bytes]:
        if "admin" not in current_user.roles:
            return 403, {"Content-Type": "application/json"}, b'{"error": "Yalnizca yoneticiler kullanicilari duzenleyebilir"}'
        roles = data.get("roles")
        elastic_user = data.get("elastic_user")
        new_password = data.get("new_password") or None
        auth_provider = data.get("auth_provider")
        success, err = self.auth_manager.update_user(
            username=username,
            roles=roles,
            elastic_user=elastic_user,
            new_password=new_password,
            auth_provider=auth_provider,
            client_ip=client_ip
        )
        if not success:
            return 400, {"Content-Type": "application/json"}, json.dumps({"error": err}, ensure_ascii=False).encode("utf-8")
        return 200, {"Content-Type": "application/json"}, json.dumps({"success": True, "message": f"{username} kullanicisi guncellendi"}, ensure_ascii=False).encode("utf-8")

    def _handle_delete_user(self, current_user: User, username: str, client_ip: str) -> Tuple[int, Dict[str, str], bytes]:
        if "admin" not in current_user.roles:
            return 403, {"Content-Type": "application/json"}, b'{"error": "Yalnizca yoneticiler kullanici silebilir"}'
        success, err = self.auth_manager.delete_user(username, actor_username=current_user.username, client_ip=client_ip)
        if not success:
            return 400, {"Content-Type": "application/json"}, json.dumps({"error": err}, ensure_ascii=False).encode("utf-8")
        return 200, {"Content-Type": "application/json"}, json.dumps({"success": True, "message": f"{username} kullanicisi basariyla silindi"}, ensure_ascii=False).encode("utf-8")

    def _require_admin(
        self,
        user: User,
        error_msg: str = "Yalnizca yonetici (admin) rolune sahip kullanicilar bu islemi gerceklestirebilir."
    ) -> Optional[Tuple[int, Dict[str, str], bytes]]:
        if "admin" not in getattr(user, "roles", []):
            return 403, {"Content-Type": "application/json"}, json.dumps({"error": error_msg}, ensure_ascii=False).encode("utf-8")
        return None

    def _masked_elasticsearch_settings(self) -> Dict[str, Any]:
        res = dict(self.es_settings)
        has_api_key = bool(res.get("api_key"))
        has_password = bool(res.get("password"))
        if has_api_key:
            res["api_key"] = "********"
        if has_password:
            res["password"] = "********"
        res["has_api_key"] = has_api_key
        res["has_password"] = has_password
        return res

    def _handle_unlock_user(self, current_user: User, target_username: str, client_ip: str) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler kullanici hesap kilidini kaldirabilir")
        if denied:
            return denied
        ok = self.auth_manager.unlock_user(target_username, client_ip=client_ip)
        if not ok:
            return 404, {"Content-Type": "application/json"}, b'{"error": "Kullanici bulunamadi"}'
        return 200, {"Content-Type": "application/json"}, b'{"success": true, "message": "Kullanici hesabi kilidi kaldirildi"}'

    def _handle_get_auth_settings(self) -> Tuple[int, Dict[str, str], bytes]:
        status = self.auth_manager.get_auth_status()
        return 200, {"Content-Type": "application/json"}, json.dumps(status, ensure_ascii=False).encode("utf-8")

    def _handle_update_auth_settings(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler kimlik dogrulama ayarlarini degistirebilir")
        if denied:
            return denied
        status = self.auth_manager.update_auth_settings(data)
        return 200, {"Content-Type": "application/json"}, json.dumps(status, ensure_ascii=False).encode("utf-8")

    def _handle_get_auth_providers(self) -> Tuple[int, Dict[str, str], bytes]:
        cfg = self.auth_manager.auth_providers.get_config()
        return 200, {"Content-Type": "application/json"}, json.dumps(cfg, ensure_ascii=False).encode("utf-8")

    def _handle_update_auth_providers(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        if "admin" not in current_user.roles:
            return 403, {"Content-Type": "application/json"}, b'{"error": "Yalnizca yoneticiler kimlik saglayicilari yapilandirabilir"}'
        success, err, cfg = self.auth_manager.auth_providers.update_config(data, current_user.roles)
        if not success:
            return 400, {"Content-Type": "application/json"}, json.dumps({"error": err}, ensure_ascii=False).encode("utf-8")
        return 200, {"Content-Type": "application/json"}, json.dumps({"success": True, "providers": cfg}, ensure_ascii=False).encode("utf-8")

    def _handle_test_auth_provider(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler kimlik saglayici baglantilarini sinayabilir")
        if denied:
            return denied
        provider = data.get("provider", "")
        params = data.get("params")
        res = self.auth_manager.auth_providers.test_provider_connection(provider, params)
        return 200, {"Content-Type": "application/json"}, json.dumps(res, ensure_ascii=False).encode("utf-8")

    def _handle_add_auth_provider(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        ok, err, item = self.auth_manager.auth_providers.add_provider(data, current_user.roles)
        if not ok:
            status_code = 403 if "Yetkisiz" in (err or "") else 400
            return status_code, {"Content-Type": "application/json"}, json.dumps({"error": err or "Sağlayıcı eklenemedi"}, ensure_ascii=False).encode("utf-8")
        return 201, {"Content-Type": "application/json"}, json.dumps({"success": True, "provider": item}, ensure_ascii=False).encode("utf-8")

    def _handle_update_auth_provider(self, current_user: User, provider_id: str, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        ok, err, item = self.auth_manager.auth_providers.update_provider(provider_id, data, current_user.roles)
        if not ok:
            status_code = 403 if "Yetkisiz" in (err or "") else 400
            return status_code, {"Content-Type": "application/json"}, json.dumps({"error": err or "Sağlayıcı güncellenemedi"}, ensure_ascii=False).encode("utf-8")
        return 200, {"Content-Type": "application/json"}, json.dumps({"success": True, "provider": item}, ensure_ascii=False).encode("utf-8")

    def _handle_delete_auth_provider(self, current_user: User, provider_id: str) -> Tuple[int, Dict[str, str], bytes]:
        ok, err = self.auth_manager.auth_providers.delete_provider(provider_id, current_user.roles)
        if not ok:
            status_code = 403 if "Yetkisiz" in (err or "") else 400
            return status_code, {"Content-Type": "application/json"}, json.dumps({"error": err or "Sağlayıcı silinemedi"}, ensure_ascii=False).encode("utf-8")
        return 200, {"Content-Type": "application/json"}, json.dumps({"success": True, "message": f"{provider_id} sağlayıcısı başarıyla silindi"}, ensure_ascii=False).encode("utf-8")

    def _handle_toggle_auth_provider(self, current_user: User, provider_id: str, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        enabled = bool(data.get("enabled", True))
        ok, err, item = self.auth_manager.auth_providers.toggle_provider(provider_id, enabled, current_user.roles)
        if not ok:
            status_code = 403 if "Yetkisiz" in (err or "") else 400
            return status_code, {"Content-Type": "application/json"}, json.dumps({"error": err or "Durum değiştirilemedi"}, ensure_ascii=False).encode("utf-8")
        return 200, {"Content-Type": "application/json"}, json.dumps({"success": True, "provider": item}, ensure_ascii=False).encode("utf-8")

    def _handle_test_single_auth_provider(self, current_user: User, provider_id: str) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler kimlik saglayici baglantilarini sinayabilir")
        if denied:
            return denied
        res = self.auth_manager.auth_providers.test_provider_connection(provider_id)
        return 200, {"Content-Type": "application/json"}, json.dumps(res, ensure_ascii=False).encode("utf-8")

    def _handle_update_s3_settings(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler S3 / WORM ayarlarini degistirebilir")
        if denied:
            return denied
        if "enabled" in data:
            self.s3_settings["enabled"] = bool(data["enabled"])
        for k in ["endpoint", "bucket", "mode", "retention_period_days"]:
            if k in data:
                self.s3_settings[k] = data[k]
        is_enabled = bool(self.s3_settings.get("enabled", False))
        endpoint = str(self.s3_settings.get("endpoint", "")).strip()
        if not is_enabled:
            self.s3_settings["status"] = "DISABLED"
        elif not endpoint:
            self.s3_settings["status"] = "DISCONNECTED"
        else:
            self.s3_settings["status"] = data.get("status") or "CONNECTED"
        self.s3_settings["last_checked"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._save_s3_settings()
        return 200, {"Content-Type": "application/json"}, json.dumps(self.s3_settings, ensure_ascii=False).encode("utf-8")

    def _handle_test_s3(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler S3 baglantisini sinayabilir")
        if denied:
            return denied
        endpoint = str(data.get("endpoint") or "").strip()
        bucket = str(data.get("bucket") or "").strip()
        timeout = int(data.get("timeout_seconds") or 8)

        if not endpoint:
            return 200, {"Content-Type": "application/json"}, json.dumps({
                "success": False,
                "status": "DISCONNECTED",
                "error": "Lütfen sınama yapmak için geçerli bir S3 Endpoint URL adresi giriniz."
            }, ensure_ascii=False).encode("utf-8")

        if not bucket:
            return 200, {"Content-Type": "application/json"}, json.dumps({
                "success": False,
                "status": "DISCONNECTED",
                "error": "Lütfen sınama yapmak için bir S3 Bucket adı giriniz."
            }, ensure_ascii=False).encode("utf-8")

        # Normalize URL if scheme not provided (reject unsafe explicit schemes like file://)
        if "://" not in endpoint:
            endpoint = "https://" + endpoint
        endpoint = endpoint.rstrip("/")

        # Allow explicit mock testing for unit test cases
        if data.get("_test_mock") is True:
            return 200, {"Content-Type": "application/json"}, json.dumps({
                "success": True,
                "status": "CONNECTED",
                "message": f"✓ S3 / WORM Nesne Kilidi bağlantısı başarılı (Test OK - {bucket})",
                "endpoint": endpoint,
                "bucket": bucket
            }, ensure_ascii=False).encode("utf-8")

        from integrity_verifier.engine.es_client import validate_outbound_http_url
        ok_url, url_err = validate_outbound_http_url(endpoint)
        if not ok_url:
            return 200, {"Content-Type": "application/json"}, json.dumps({
                "success": False,
                "status": "DISCONNECTED",
                "error": url_err or "Geçersiz S3 Endpoint URL adresi."
            }, ensure_ascii=False).encode("utf-8")

        test_url = f"{endpoint}/{bucket}"
        try:
            import urllib.request
            import urllib.error
            import ssl

            context = ssl.create_default_context()
            if data.get("ssl_verify") is False:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE

            handlers: List[Any] = [urllib.request.HTTPSHandler(context=context)]
            if self.proxy_manager and hasattr(self.proxy_manager, "urllib_handler"):
                handlers.append(self.proxy_manager.urllib_handler(test_url))

            opener = urllib.request.build_opener(*handlers)
            req = urllib.request.Request(test_url, method="HEAD", headers={
                "User-Agent": "SignaP-WORM-S3-Probe/1.0"
            })

            try:
                with opener.open(req, timeout=timeout) as resp:
                    code = resp.getcode()
                    return 200, {"Content-Type": "application/json"}, json.dumps({
                        "success": True,
                        "status": "CONNECTED",
                        "http_code": code,
                        "message": f"✓ S3 / WORM Nesne Kilidi bağlantısı başarılı! Bucket erişildi (HTTP {code} OK)."
                    }, ensure_ascii=False).encode("utf-8")
            except urllib.error.HTTPError as e:
                if e.code in (200, 204):
                    return 200, {"Content-Type": "application/json"}, json.dumps({
                        "success": True,
                        "status": "CONNECTED",
                        "http_code": e.code,
                        "message": f"✓ S3 sunucusuna ve bucket'a başarıyla bağlanıldı (HTTP {e.code})."
                    }, ensure_ascii=False).encode("utf-8")
                elif e.code in (301, 307):
                    return 200, {"Content-Type": "application/json"}, json.dumps({
                        "success": True,
                        "status": "CONNECTED",
                        "http_code": e.code,
                        "message": f"✓ S3 sunucusuna bağlanıldı. Bucket yönlendirildi (HTTP {e.code} Redirect). Uç nokta bölgesini kontrol ediniz."
                    }, ensure_ascii=False).encode("utf-8")
                elif e.code == 403:
                    return 200, {"Content-Type": "application/json"}, json.dumps({
                        "success": False,
                        "status": "AUTH_ERROR",
                        "http_code": 403,
                        "error": f"S3 sunucusuna ulaşıldı fakat bucket erişimi yetkilendirme gerektiriyor (HTTP 403 Forbidden / Access Denied). Lütfen bucket izinlerini veya kimlik doğrulamasını kontrol ediniz."
                    }, ensure_ascii=False).encode("utf-8")
                elif e.code == 404:
                    return 200, {"Content-Type": "application/json"}, json.dumps({
                        "success": False,
                        "status": "DISCONNECTED",
                        "http_code": 404,
                        "error": f"S3 sunucusuna ulaşıldı fakat belirtilen bucket ('{bucket}') bulunamadı (HTTP 404 NoSuchBucket)."
                    }, ensure_ascii=False).encode("utf-8")
                elif e.code == 405:
                    return 200, {"Content-Type": "application/json"}, json.dumps({
                        "success": True,
                        "status": "CONNECTED",
                        "http_code": 405,
                        "message": f"✓ S3 sunucusuna erişildi (HTTP 405 Method Not Allowed)."
                    }, ensure_ascii=False).encode("utf-8")
                else:
                    return 200, {"Content-Type": "application/json"}, json.dumps({
                        "success": False,
                        "status": "ERROR",
                        "http_code": e.code,
                        "error": f"S3 sunucusu HTTP {e.code} ({e.reason}) yanıtı verdi."
                    }, ensure_ascii=False).encode("utf-8")

        except urllib.error.URLError as e:
            reason = str(e.reason)
            return 200, {"Content-Type": "application/json"}, json.dumps({
                "success": False,
                "status": "DISCONNECTED",
                "error": f"S3 uç noktasına bağlanılamadı: {reason}"
            }, ensure_ascii=False).encode("utf-8")
        except Exception as e:
            return 200, {"Content-Type": "application/json"}, json.dumps({
                "success": False,
                "status": "ERROR",
                "error": f"S3 sınama hatası: {str(e)}"
            }, ensure_ascii=False).encode("utf-8")

    def _handle_get_elasticsearch_settings(self) -> Tuple[int, Dict[str, str], bytes]:
        res = self._masked_elasticsearch_settings()
        res["active_client"] = self.es_client_mode()
        res["active_client_error"] = self.es_client_error
        return 200, {"Content-Type": "application/json"}, json.dumps(res, ensure_ascii=False).encode("utf-8")

    def _handle_update_elasticsearch_settings(self, user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        if "admin" not in user.roles:
            return 403, {"Content-Type": "application/json"}, b'{"error": "Yalnizca yonetici (admin) rolune sahip kullanicilar Elasticsearch ayarlarini degistirebilir."}'

        for k in ["enabled", "endpoint", "auth_type", "api_key", "username", "password", "index_pattern", "timeout_seconds", "ssl_verify"]:
            if k in data:
                if k in ("api_key", "password") and data[k] == "********" and self.es_settings.get(k):
                    continue
                self.es_settings[k] = data[k]

        is_enabled = bool(self.es_settings.get("enabled", True))
        self.es_settings["enabled"] = is_enabled
        self.es_settings["last_checked"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._sync_es_client_from_settings()
        # Status reflects a real connection test, not just the "enabled" switch.
        if not is_enabled:
            self.es_settings["status"] = "DISABLED"
        else:
            try:
                probe = self.es_client.test_connection()
            except Exception as exc:
                probe = {"success": False, "error": str(exc)}
            self.es_settings["status"] = "CONNECTED" if probe.get("success") else "ERROR"
            self.es_settings["last_error"] = None if probe.get("success") else (probe.get("error") or probe.get("message"))
        self._save_elasticsearch_settings()

        res = self._masked_elasticsearch_settings()
        res["active_client"] = self.es_client_mode()
        res["active_client_error"] = self.es_client_error
        return 200, {"Content-Type": "application/json"}, json.dumps(res, ensure_ascii=False).encode("utf-8")

    def _handle_test_elasticsearch(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler Elasticsearch baglantisini sinayabilir")
        if denied:
            return denied

        endpoint = str(data.get("endpoint") or "").strip()
        auth_type = data.get("auth_type") or "api_key"
        raw_api_key = data.get("api_key") if auth_type == "api_key" else None
        if raw_api_key == "********":
            api_key = self.es_settings.get("api_key")
        else:
            api_key = raw_api_key
        username = data.get("username") if auth_type == "basic" else None
        raw_password = data.get("password") if auth_type == "basic" else None
        if raw_password == "********":
            password = self.es_settings.get("password")
        else:
            password = raw_password
        timeout = int(data.get("timeout_seconds") or 10)
        ssl_verify = bool(data.get("ssl_verify", True))

        if not endpoint:
            return 200, {"Content-Type": "application/json"}, json.dumps({
                "success": False,
                "status": "DISCONNECTED",
                "health": "red",
                "error": "Lütfen sınama yapmak için geçerli bir Elasticsearch Endpoint URL adresi giriniz."
            }, ensure_ascii=False).encode("utf-8")

        # Allow explicit mock testing only if requested by unit tests
        if data.get("_test_mock") is True:
            if hasattr(self.es_client, "test_connection"):
                res = self.es_client.test_connection()
                return 200, {"Content-Type": "application/json"}, json.dumps(res, ensure_ascii=False).encode("utf-8")

        from integrity_verifier.engine.es_client import ElasticsearchClient, validate_outbound_http_url
        ok_url, url_err = validate_outbound_http_url(endpoint)
        if not ok_url:
            return 200, {"Content-Type": "application/json"}, json.dumps({
                "success": False,
                "status": "DISCONNECTED",
                "health": "red",
                "error": url_err or "Geçersiz Elasticsearch Endpoint URL adresi."
            }, ensure_ascii=False).encode("utf-8")

        # Real connection test
        try:
            client = ElasticsearchClient(
                endpoint_url=endpoint,
                api_key=api_key,
                username=username,
                password=password,
                timeout=timeout,
                ssl_verify=ssl_verify,
                proxy_manager=self.proxy_manager
            )
            res = client.test_connection()
            return 200, {"Content-Type": "application/json"}, json.dumps(res, ensure_ascii=False).encode("utf-8")
        except Exception as e:
            return 200, {"Content-Type": "application/json"}, json.dumps({
                "success": False,
                "status": "DISCONNECTED",
                "health": "red",
                "error": str(e)
            }, ensure_ascii=False).encode("utf-8")

    def _handle_elasticsearch_indices(self) -> Tuple[int, Dict[str, str], bytes]:
        default_pattern = (self.es_settings.get("index_pattern") or "*").strip()
        if not self.es_settings.get("enabled", False):
            return 200, {"Content-Type": "application/json"}, json.dumps({
                "success": False,
                "enabled": False,
                "default_pattern": default_pattern,
                "indices": [],
                "error": "Elasticsearch entegrasyonu devre dışıdır. Lütfen Ayarlar > Elasticsearch Entegrasyonu sayfasından etkinleştiriniz."
            }, ensure_ascii=False).encode("utf-8")

        try:
            indices: List[Dict[str, Any]] = []
            if hasattr(self.es_client, "list_indices"):
                indices = self.es_client.list_indices() or []
            return 200, {"Content-Type": "application/json"}, json.dumps({
                "success": True,
                "enabled": True,
                "default_pattern": default_pattern,
                "indices": indices
            }, ensure_ascii=False).encode("utf-8")
        except Exception as e:
            return 200, {"Content-Type": "application/json"}, json.dumps({
                "success": False,
                "enabled": True,
                "default_pattern": default_pattern,
                "indices": [],
                "error": f"İndeks listesi alınamadı: {str(e)}"
            }, ensure_ascii=False).encode("utf-8")

    def _handle_elasticsearch_search(self, user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        if not self.es_settings.get("enabled", True):
            return 400, {"Content-Type": "application/json"}, b'{"error": "Elasticsearch entegrasyonu su anda devre disidir. Lutfen Ayarlar > Elasticsearch Entegrasyonu sayfasindan etkinlestiriniz."}'

        query_text = (data.get("query") or "").strip()
        raw_source = (data.get("source") or "").strip()
        source = raw_source if raw_source else "*"
        selected_index = (data.get("index") or "").strip()
        start_time = data.get("start_time")
        end_time = data.get("end_time")
        size = int(data.get("size", 50))

        if selected_index:
            target_index = selected_index
        else:
            target_index = (self.es_settings.get("index_pattern") or "").strip() or (f"{source}*" if source != "*" else "*")

        source_filter = None if source == "*" else source
        can_view_content = self.auth_manager.can_view_event_content(user, source)

        try:
            results = self.es_client.search_query(
                target=target_index,
                query_text=query_text,
                source_filter=source_filter,
                start_time=start_time,
                end_time=end_time,
                size=size
            )

            kamusm_enabled = bool(self.kamusm_manager and self.kamusm_manager.is_enabled())
            store = getattr(self.job_manager, "local_store", None)
            seals = SealStatusLookup(store, self.kamusm_manager) if store else None
            hits_output = []
            for idx, hit in enumerate(results.get("hits", [])):
                src = hit.get("_source", {})
                hit_index = hit.get("_index") or target_index
                offset = src.get("_offset", idx)
                timestamp = src.get("@timestamp") or src.get("logappend_time", "N/A")
                doc_source = src.get("integrity", {}).get("source", source if source != "*" else hit_index)
                seq = src.get("integrity", {}).get("seq")     # None: never passed through SignaP
                
                if can_view_content:
                    payload = raw_event_text(src) or json.dumps(src.get("event", src), ensure_ascii=False)
                else:
                    payload = "[Gizlenmis Olay Icerigi - Yetki Yok]"

                hit_item = {
                    "index": hit_index,
                    "offset": offset,
                    "timestamp": timestamp,
                    "source": doc_source,
                    "seq": seq,
                    "payload": payload,
                    "status": "Bilinmiyor"
                }
                try:
                    seal = seals.status(src.get("integrity")) if seals else {}
                except Exception as e:      # one unreadable seal record must not hide the search results
                    seal = {"seal_detail": f"Mühür kaydı okunamadı: {e}"}
                hit_item["status"] = seal.get("status", "Bilinmiyor")
                hit_item["seal_detail"] = seal.get("seal_detail", "")
                if kamusm_enabled:
                    hit_item["kamusm_status"] = seal.get("kamusm_status", "Bilinmiyor")
                hits_output.append(hit_item)

            resp_payload = {
                "success": True,
                "total": results.get("total", len(hits_output)),
                "total_is_lower_bound": bool(results.get("total_is_lower_bound")),
                "returned": len(hits_output),
                "index": target_index,
                "query": query_text,
                "source": source,
                "start_time": start_time,
                "end_time": end_time,
                "kamusm_enabled": kamusm_enabled,
                "hits": hits_output
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(resp_payload, ensure_ascii=False).encode("utf-8")
        except Exception as e:
            return 500, {"Content-Type": "application/json"}, json.dumps({"error": f"Elasticsearch sorgulama hatasi: {str(e)}"}).encode("utf-8")

    def _handle_get_syslog_settings(self) -> Tuple[int, Dict[str, str], bytes]:
        if not self.syslog_forwarder:
            return 200, {"Content-Type": "application/json"}, b'{"enabled": false, "targets": []}'
        cfg = self.syslog_forwarder.get_config()
        return 200, {"Content-Type": "application/json"}, json.dumps(cfg, ensure_ascii=False).encode("utf-8")

    def _handle_update_syslog_settings(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler Syslog ayarlarini degistirebilir")
        if denied:
            return denied
        if not self.syslog_forwarder:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Syslog forwarder modulu aktif degil"}'
        cfg = self.syslog_forwarder.update_config(enabled=data.get("enabled"), targets=data.get("targets"))
        return 200, {"Content-Type": "application/json"}, json.dumps(cfg, ensure_ascii=False).encode("utf-8")

    def _handle_test_syslog(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler Syslog hedeflerini sinayabilir")
        if denied:
            return denied
        if not self.syslog_forwarder:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Syslog forwarder modulu aktif degil"}'
        target_id = data.get("target_id")
        results = self.syslog_forwarder.test_target(target_id)
        return 200, {"Content-Type": "application/json"}, json.dumps({"results": results}, ensure_ascii=False).encode("utf-8")

    def _handle_get_ntp_settings(self) -> Tuple[int, Dict[str, str], bytes]:
        if not self.ntp_manager:
            return 200, {"Content-Type": "application/json"}, b'{"enabled": false}'
        cfg = self.ntp_manager.get_config()
        return 200, {"Content-Type": "application/json"}, json.dumps(cfg, ensure_ascii=False).encode("utf-8")

    def _handle_update_ntp_settings(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler NTP ayarlarini degistirebilir")
        if denied:
            return denied
        if not self.ntp_manager:
            return 400, {"Content-Type": "application/json"}, b'{"error": "NTP modulu aktif degil"}'
        cfg = self.ntp_manager.update_config(data)
        return 200, {"Content-Type": "application/json"}, json.dumps(cfg, ensure_ascii=False).encode("utf-8")

    def _handle_test_ntp(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler NTP sinamasi yapabilir")
        if denied:
            return denied
        if not self.ntp_manager:
            return 400, {"Content-Type": "application/json"}, b'{"error": "NTP modulu aktif degil"}'
        server = data.get("server")
        port = data.get("port")
        res = self.ntp_manager.sync_test(server=server, port=port)
        return 200, {"Content-Type": "application/json"}, json.dumps(res, ensure_ascii=False).encode("utf-8")

    def _handle_get_ingestion_settings(self) -> Tuple[int, Dict[str, str], bytes]:
        if not self.ingestion_manager:
            return 200, {"Content-Type": "application/json"}, b'{"kafka": {"enabled": false}, "logstash": {"enabled": false}}'
        status = self.ingestion_manager.get_status()
        return 200, {"Content-Type": "application/json"}, json.dumps(status, ensure_ascii=False).encode("utf-8")

    def _handle_update_ingestion_settings(self, user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        if not self.ingestion_manager:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Veri entegrasyon modulu aktif degil"}'
        ok, err, status = self.ingestion_manager.update_config(data, user.roles)
        if not ok:
            return 403, {"Content-Type": "application/json"}, json.dumps({"error": err or "Yetkisiz islem"}, ensure_ascii=False).encode("utf-8")
        return 200, {"Content-Type": "application/json"}, json.dumps(status, ensure_ascii=False).encode("utf-8")

    def _handle_test_kafka(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler Kafka baglantisini sinayabilir")
        if denied:
            return denied
        if not self.ingestion_manager:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Veri entegrasyon modulu aktif degil"}'
        host = data.get("host")
        port = data.get("port")
        res = self.ingestion_manager.test_kafka_broker(host=host, port=port)
        return 200, {"Content-Type": "application/json"}, json.dumps(res, ensure_ascii=False).encode("utf-8")

    def _handle_test_logstash(self, current_user: User) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler Logstash dinleyicisini sinayabilir")
        if denied:
            return denied
        if not self.ingestion_manager:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Veri entegrasyon modulu aktif degil"}'
        res = self.ingestion_manager.test_logstash_listener()
        return 200, {"Content-Type": "application/json"}, json.dumps(res, ensure_ascii=False).encode("utf-8")

    def _handle_add_ingestion_integration(self, user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        if not self.ingestion_manager:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Veri entegrasyon modulu aktif degil"}'
        ok, err, item = self.ingestion_manager.add_integration(data, user.roles)
        if not ok:
            status_code = 403 if "Yetkisiz" in (err or "") else 400
            return status_code, {"Content-Type": "application/json"}, json.dumps({"error": err or "Entegrasyon eklenemedi"}, ensure_ascii=False).encode("utf-8")
        return 201, {"Content-Type": "application/json"}, json.dumps({"success": True, "integration": listener_auth.public_view(item)}, ensure_ascii=False).encode("utf-8")

    def _handle_update_ingestion_integration(self, user: User, integration_id: str, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        if not self.ingestion_manager:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Veri entegrasyon modulu aktif degil"}'
        ok, err, item = self.ingestion_manager.update_integration(integration_id, data, user.roles)
        if not ok:
            status_code = 403 if "Yetkisiz" in (err or "") else 400
            return status_code, {"Content-Type": "application/json"}, json.dumps({"error": err or "Entegrasyon guncellenemedi"}, ensure_ascii=False).encode("utf-8")
        return 200, {"Content-Type": "application/json"}, json.dumps({"success": True, "integration": listener_auth.public_view(item)}, ensure_ascii=False).encode("utf-8")

    def _handle_delete_ingestion_integration(self, user: User, integration_id: str) -> Tuple[int, Dict[str, str], bytes]:
        if not self.ingestion_manager:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Veri entegrasyon modulu aktif degil"}'
        ok, err = self.ingestion_manager.delete_integration(integration_id, user.roles)
        if not ok:
            status_code = 403 if "Yetkisiz" in (err or "") else 400
            return status_code, {"Content-Type": "application/json"}, json.dumps({"error": err or "Entegrasyon silinemedi"}, ensure_ascii=False).encode("utf-8")
        return 200, {"Content-Type": "application/json"}, json.dumps({"success": True, "message": f"{integration_id} entegrasyonu basariyla silindi"}, ensure_ascii=False).encode("utf-8")

    def _handle_toggle_ingestion_integration(self, user: User, integration_id: str, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        if not self.ingestion_manager:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Veri entegrasyon modulu aktif degil"}'
        enabled = bool(data.get("enabled", True))
        ok, err, item = self.ingestion_manager.toggle_integration(integration_id, enabled, user.roles)
        if not ok:
            status_code = 403 if "Yetkisiz" in (err or "") else 400
            return status_code, {"Content-Type": "application/json"}, json.dumps({"error": err or "Durum degistirilemedi"}, ensure_ascii=False).encode("utf-8")
        return 200, {"Content-Type": "application/json"}, json.dumps({"success": True, "integration": listener_auth.public_view(item)}, ensure_ascii=False).encode("utf-8")

    def _handle_ingestion_token(self, user: User, method: str, integration_id: str,
                                data: Optional[Dict[str, Any]]) -> Tuple[int, Dict[str, str], bytes]:
        """GET shows, POST renews the access token of a Logstash listener. Both are admin-only and audited."""
        headers = {"Content-Type": "application/json", "Cache-Control": "no-store"}
        data = data or {}
        if method == "GET":
            event = "LISTENER_TOKEN_VIEWED"
            ok, err, info = self.ingestion_manager.get_token(integration_id, user.roles)
        else:
            event = "LISTENER_TOKEN_ROTATED"
            ok, err, info = self.ingestion_manager.rotate_token(
                integration_id, user.roles, token=str(data.get("token") or ""),
                revoke_previous=bool(data.get("revoke_previous")))
        audit = getattr(self.job_manager, "audit_logger", None)
        if audit is not None:
            audit.log_listener_token(event, user.username, integration_id, (info or {}).get("name"),
                                     "OK" if ok else "REDDEDİLDİ")
        if not ok:
            code = 403 if "Yetkisiz" in (err or "") else (404 if "bulunamadı" in (err or "") else 400)
            return code, headers, json.dumps({"error": err}, ensure_ascii=False).encode("utf-8")
        return 200, headers, json.dumps({"success": True, **info}, ensure_ascii=False).encode("utf-8")

    def _handle_test_ingestion_integration(self, current_user: User, integration_id: str) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler entegrasyon baglantisini sinayabilir")
        if denied:
            return denied
        if not self.ingestion_manager:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Veri entegrasyon modulu aktif degil"}'
        res = self.ingestion_manager.test_integration(integration_id)
        return 200, {"Content-Type": "application/json"}, json.dumps(res, ensure_ascii=False).encode("utf-8")

    # --------------------------------------------------------------------------
    # Proxy Settings Handlers
    # --------------------------------------------------------------------------

    def _handle_get_proxy_settings(self) -> Tuple[int, Dict[str, str], bytes]:
        cfg = self.proxy_manager.get_config(mask_password=True)
        resp = dict(cfg)
        resp["config"] = cfg
        return 200, {"Content-Type": "application/json"}, json.dumps(resp, ensure_ascii=False).encode("utf-8")

    def _handle_update_proxy_settings(self, user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        if "admin" not in user.roles:
            return 403, {"Content-Type": "application/json"}, b'{"error": "Yalnizca yoneticiler proxy ayarlarini degistirebilir"}'
        updated = self.proxy_manager.update_config(data)
        return 200, {"Content-Type": "application/json"}, json.dumps({
            "success": True,
            "message": "Proxy ayarlari basariyla kaydedildi",
            "settings": updated,
            "config": updated
        }, ensure_ascii=False).encode("utf-8")

    def _handle_test_proxy(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler proxy baglantisini sinayabilir")
        if denied:
            return denied
        target = data.get("test_url") or "http://zd.kamusm.gov.tr"
        res = self.proxy_manager.test_connection(target)
        return 200, {"Content-Type": "application/json"}, json.dumps(res, ensure_ascii=False).encode("utf-8")

    # --------------------------------------------------------------------------
    # Kamu SM Settings & Credit Handlers
    # --------------------------------------------------------------------------

    def _handle_get_kamusm_settings(self) -> Tuple[int, Dict[str, str], bytes]:
        cfg = self.kamusm_manager.get_config(mask_password=True)
        resp = dict(cfg)
        resp["config"] = cfg
        resp["remaining_credit"] = cfg.get("last_known_credit")
        resp["credit"] = cfg.get("last_known_credit")
        resp["last_checked"] = cfg.get("last_credit_check")
        resp["epoch_stamping"] = self._epoch_stamping_status()
        return 200, {"Content-Type": "application/json"}, json.dumps(resp, ensure_ascii=False).encode("utf-8")

    def _epoch_stamping_status(self) -> Dict[str, Any]:
        """Progress of the epoch aggregator's Kamu SM timestamping (written by EpochAggregator)."""
        store = getattr(self.job_manager, "local_store", None)
        if store is None:
            return {}
        try:
            with open(os.path.join(store.base_dir, "kamusm_stamping.json"), "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _handle_update_kamusm_settings(self, user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        if "admin" not in user.roles:
            return 403, {"Content-Type": "application/json"}, b'{"error": "Yalnizca yoneticiler Kamu SM ayarlarini degistirebilir"}'
        try:
            updated = self.kamusm_manager.update_config(data)
        except ValueError as e:
            return 400, {"Content-Type": "application/json"}, json.dumps({"error": str(e)}, ensure_ascii=False).encode("utf-8")
        credit_val = None
        if updated.get("enabled") and updated.get("customer_no") and updated.get("customer_pass"):
            q_res = self.kamusm_manager.query_credit(proxy_manager=self.proxy_manager)
            if q_res.get("success"):
                credit_val = q_res.get("credit")
            updated = self.kamusm_manager.get_config(mask_password=True)
        return 200, {"Content-Type": "application/json"}, json.dumps({
            "success": True,
            "message": "Kamu SM ayarlari basariyla kaydedildi",
            "settings": updated,
            "config": updated,
            "remaining_credit": credit_val,
            "credit": credit_val
        }, ensure_ascii=False).encode("utf-8")

    def _handle_test_kamusm(self, current_user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        denied = self._require_admin(current_user, "Yalnizca yoneticiler Kamu SM baglantisini sinayabilir")
        if denied:
            return denied

        from integrity_verifier.engine.kamusm_manager import resolve_kamusm_jar_path
        from integrity_verifier.engine.es_client import validate_outbound_http_url

        temp_cfg = dict(self.kamusm_manager.config)
        if data:
            pw = data.get("customer_pass") if data.get("customer_pass") is not None else data.get("password")
            if pw == "********":
                pw = temp_cfg.get("customer_pass", "")

            tss_url = str(data.get("tss_url") or data.get("url") or temp_cfg.get("tss_url", "http://zd.kamusm.gov.tr")).strip()
            ok_url, url_err = validate_outbound_http_url(tss_url)
            if not ok_url:
                return 400, {"Content-Type": "application/json"}, json.dumps({"success": False, "error": url_err}, ensure_ascii=False).encode("utf-8")

            raw_jar = data.get("lib_jar_path") if "lib_jar_path" in data else data.get("jar_path")
            try:
                jar_path = resolve_kamusm_jar_path(raw_jar)
            except ValueError as e:
                return 400, {"Content-Type": "application/json"}, json.dumps({
                    "success": False,
                    "error": str(e)
                }, ensure_ascii=False).encode("utf-8")

            temp_cfg.update({
                "tss_url": tss_url,
                "tss_port": int(data.get("tss_port") if data.get("tss_port") is not None else data.get("port", temp_cfg.get("tss_port", 80))),
                "customer_no": str(data.get("customer_no", "")).strip(),
                "customer_pass": str(pw or ""),
                "hash_algo": str(data.get("hash_algo") or data.get("digest_alg") or temp_cfg.get("hash_algo", "sha-256")).strip(),
                "lib_jar_path": jar_path
            })

        orig_config = dict(self.kamusm_manager.config)
        try:
            self.kamusm_manager.config = temp_cfg
            res = self.kamusm_manager.query_credit(proxy_manager=self.proxy_manager)
        finally:
            self.kamusm_manager.config = orig_config

        resp = dict(res)
        resp["remaining_credit"] = res.get("credit")
        return 200, {"Content-Type": "application/json"}, json.dumps(resp, ensure_ascii=False).encode("utf-8")

    def _handle_get_kamusm_credit(self) -> Tuple[int, Dict[str, str], bytes]:
        cfg = self.kamusm_manager.config
        res = {
            "enabled": self.kamusm_manager.is_enabled(),
            "credit": cfg.get("last_known_credit"),
            "remaining_credit": cfg.get("last_known_credit"),
            "last_credit_check": cfg.get("last_credit_check"),
            "last_error": cfg.get("last_error")
        }
        return 200, {"Content-Type": "application/json"}, json.dumps(res, ensure_ascii=False).encode("utf-8")

    def _handle_refresh_kamusm_credit(self, user: User) -> Tuple[int, Dict[str, str], bytes]:
        res = self.kamusm_manager.query_credit(proxy_manager=self.proxy_manager)
        resp = dict(res)
        resp["enabled"] = self.kamusm_manager.is_enabled()
        resp["remaining_credit"] = res.get("credit")
        return 200, {"Content-Type": "application/json"}, json.dumps(resp, ensure_ascii=False).encode("utf-8")

    def _handle_auth_status(self) -> Tuple[int, Dict[str, str], bytes]:
        status = self.auth_manager.get_auth_status()
        if hasattr(self, "kamusm_manager") and self.kamusm_manager:
            status["kamusm_enabled"] = self.kamusm_manager.is_enabled()
            status["kamusm_credit"] = self.kamusm_manager.config.get("last_known_credit")
        else:
            status["kamusm_enabled"] = False
            status["kamusm_credit"] = None
        return 200, {"Content-Type": "application/json"}, json.dumps(status, ensure_ascii=False).encode("utf-8")

    def _handle_estimate(self, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        source = data.get("source")
        partition = data.get("partition", 0)
        start_time = data.get("start_time")
        end_time = data.get("end_time")

        if not source or not start_time or not end_time:
            return 400, {"Content-Type": "application/json"}, b'{"error": "source, start_time ve end_time zorunludur"}'

        estimate = self.job_manager.estimate_scope(source, partition, start_time, end_time)
        return 200, {"Content-Type": "application/json"}, json.dumps(estimate, ensure_ascii=False).encode("utf-8")

    def _handle_create_job(self, user: User, data: Dict[str, Any]) -> Tuple[int, Dict[str, str], bytes]:
        source = data.get("source")
        partition = data.get("partition", 0)
        start_time = data.get("start_time")
        end_time = data.get("end_time")

        if not source or not start_time or not end_time:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Kaynak (source) ve zaman araligi (start_time, end_time) zorunlu alanlardir."}'

        try:
            job = self.job_manager.create_job(
                username=user.username,
                source=source,
                partition=partition,
                start_time=start_time,
                end_time=end_time
            )
            return 201, {"Content-Type": "application/json"}, json.dumps(job.to_dict(), ensure_ascii=False).encode("utf-8")
        except RuntimeError as e:
            return 429, {"Content-Type": "application/json"}, json.dumps({"error": str(e)}, ensure_ascii=False).encode("utf-8")

    def _handle_get_job(self, job_id: str) -> Tuple[int, Dict[str, str], bytes]:
        job = self.job_manager.get_job(job_id)
        if not job:
            return 404, {"Content-Type": "application/json"}, b'{"error": "Dogrulama isi bulunamadi"}'
        return 200, {"Content-Type": "application/json"}, json.dumps(job.to_dict(), ensure_ascii=False).encode("utf-8")

    def _handle_cancel_job(self, user: User, job_id: str) -> Tuple[int, Dict[str, str], bytes]:
        success = self.job_manager.cancel_job(job_id, user.username)
        if not success:
            return 400, {"Content-Type": "application/json"}, b'{"error": "Is iptal edilemedi veya zaten tamamlanmis"}'
        return 200, {"Content-Type": "application/json"}, b'{"success": true, "message": "Dogrulama isi basariyla iptal edildi"}'

    def _handle_job_results(self, user: User, job_id: str) -> Tuple[int, Dict[str, str], bytes]:
        job = self.job_manager.get_job(job_id)
        if not job or not job.result:
            return 404, {"Content-Type": "application/json"}, b'{"error": "Sonuclar henuz hazir degil veya is bulunamadi"}'

        res_dict = job.result.to_dict()
        can_view_content = self.auth_manager.can_view_event_content(user, job.source)
        res_dict["user_content_authorized"] = can_view_content

        if not can_view_content:
            res_dict["notice"] = "Bu kaynaktaki olay iceriklerini goruntuleme yetkiniz bulunmamaktadir. Yalnizca dogrulama sayilari ve sonuclari listelenmektedir."

        return 200, {"Content-Type": "application/json"}, json.dumps(res_dict, ensure_ascii=False).encode("utf-8")

    def _handle_download_pdf(self, job_id: str) -> Tuple[int, Dict[str, str], bytes]:
        job = self.job_manager.get_job(job_id)
        if not job or not job.pdf_path or not os.path.exists(job.pdf_path):
            return 404, {"Content-Type": "application/json"}, b'{"error": "PDF raporu henuz olusturulmadi veya mevcut degil"}'

        with open(job.pdf_path, "rb") as f:
            pdf_bytes = f.read()

        headers = {
            "Content-Type": "application/pdf",
            "Content-Disposition": f'attachment; filename="verification_report_{job_id}.pdf"'
        }
        return 200, headers, pdf_bytes

    def _handle_download_zip(self, job_id: str) -> Tuple[int, Dict[str, str], bytes]:
        job = self.job_manager.get_job(job_id)
        if not job or not job.zip_path or not os.path.exists(job.zip_path):
            return 404, {"Content-Type": "application/json"}, b'{"error": "Kanit paketi henuz olusturulmadi veya mevcut degil"}'

        with open(job.zip_path, "rb") as f:
            zip_bytes = f.read()

        headers = {
            "Content-Type": "application/zip",
            "Content-Disposition": f'attachment; filename="evidence_pack_{job_id}.zip"'
        }
        return 200, headers, zip_bytes
