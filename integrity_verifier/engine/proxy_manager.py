"""
Proxy Management and Global Application Engine.
Enables configuring an enterprise forward HTTP/HTTPS proxy and automatically
applies it globally across the platform (environment variables, urllib, Kamu SM, and external outgoing requests).
"""

import json
import os
import socket
import urllib.request
import urllib.parse
from typing import Dict, Any, Optional, List, Tuple


class ProxyManager:
    def __init__(self, storage_dir: str):
        self.storage_dir = os.path.abspath(storage_dir)
        os.makedirs(self.storage_dir, exist_ok=True)
        self.config_file = os.path.join(self.storage_dir, "config.json")
        self.config = self._load_config()
        self.apply_global_env()

    def _default_config(self) -> Dict[str, Any]:
        return {
            "enabled": False,
            "protocol": "http",
            "host": "",
            "port": 8080,
            "username": "",
            "password": ""
        }

    def _load_config(self) -> Dict[str, Any]:
        if not os.path.exists(self.config_file):
            return self._default_config()
        try:
            with open(self.config_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                cfg = self._default_config()
                cfg.update(data)
                return cfg
        except Exception:
            return self._default_config()

    def _save_config(self) -> None:
        tmp = self.config_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.config, f, indent=2, ensure_ascii=False)
        os.replace(tmp, self.config_file)

    def is_enabled(self) -> bool:
        return bool(self.config.get("enabled", False))

    def get_config(self, mask_password: bool = True) -> Dict[str, Any]:
        res = dict(self.config)
        if mask_password and res.get("password"):
            res["password"] = "********"
            res["has_password"] = True
        else:
            res["has_password"] = bool(res.get("password"))
        return res

    def update_config(self, new_data: Dict[str, Any]) -> Dict[str, Any]:
        enabled = bool(new_data.get("enabled", False))
        protocol = str(new_data.get("protocol", "http")).lower()
        if protocol not in ["http", "https"]:
            protocol = "http"
        host = str(new_data.get("host", "")).strip()
        port = int(new_data.get("port", 8080))
        username = str(new_data.get("username", "")).strip()

        # If password is masked and existing password exists, retain it
        pw_input = new_data.get("password", "")
        if pw_input == "********" and self.config.get("password"):
            password = self.config["password"]
        else:
            password = str(pw_input)

        self.config = {
            "enabled": enabled,
            "protocol": protocol,
            "host": host,
            "port": port,
            "username": username,
            "password": password
        }
        self._save_config()
        self.apply_global_env()
        return self.get_config(mask_password=True)

    def get_proxy_url(self) -> Optional[str]:
        if not self.config.get("enabled") or not self.config.get("host"):
            return None
        proto = self.config.get("protocol", "http")
        host = self.config.get("host")
        port = self.config.get("port", 8080)
        user = self.config.get("username", "")
        pwd = self.config.get("password", "")

        if user and pwd:
            user_enc = urllib.parse.quote(user, safe='')
            pwd_enc = urllib.parse.quote(pwd, safe='')
            return f"{proto}://{user_enc}:{pwd_enc}@{host}:{port}"
        elif user:
            user_enc = urllib.parse.quote(user, safe='')
            return f"{proto}://{user_enc}@{host}:{port}"
        return f"{proto}://{host}:{port}"

    def get_kamusm_proxy_args(self) -> List[str]:
        """
        Returns CLI parameters for Kamu SM tools (tss-client-console / automatic_timestamper).
        [Proxy IP] [Proxy Port] OR [Proxy IP] [Proxy Port] [Proxy User] [Proxy Password]
        """
        if not self.config.get("enabled") or not self.config.get("host"):
            return []
        host = self.config["host"]
        port = str(self.config.get("port", 8080))
        user = self.config.get("username", "")
        pwd = self.config.get("password", "")

        if user and pwd:
            return [host, port, user, pwd]
        elif host:
            return [host, port]
        return []

    @staticmethod
    def is_internal_host(host: str) -> bool:
        """Loopback / private targets (Elasticsearch, S3 in the same network) are never sent to the internet proxy."""
        import ipaddress
        try:
            infos = socket.getaddrinfo(host, None)
            return bool(infos) and all(not ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)
        except (OSError, ValueError):
            return False

    def urllib_handler(self, url: str) -> urllib.request.ProxyHandler:
        """Explicit handler for one target URL, so the *_PROXY environment variables cannot redirect it."""
        proxy_url = self.get_proxy_url()
        if not proxy_url or self.is_internal_host(urllib.parse.urlparse(url).hostname or ""):
            return urllib.request.ProxyHandler({})
        return urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})

    def apply_global_env(self) -> None:
        """
        Applies or clears proxy environment variables for Python standard library and sub-processes.
        """
        proxy_url = self.get_proxy_url()
        env_vars = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"]
        if proxy_url:
            for ev in env_vars:
                os.environ[ev] = proxy_url
            for ev in ("NO_PROXY", "no_proxy"):     # self-checks of the local sealing processes
                os.environ[ev] = "localhost,127.0.0.1,::1"
        else:
            for ev in env_vars:
                os.environ.pop(ev, None)

    def test_connection(self, test_target: str = "http://zd.kamusm.gov.tr", timeout: float = 5.0) -> Dict[str, Any]:
        """
        Tests reachability through the configured proxy (or directly if disabled).
        """
        if self.config.get("enabled") and not self.config.get("host"):
            return {
                "success": False,
                "error": "Proxy etkinleştirildi ancak Proxy Sunucu Adresi (Host) belirtilmedi."
            }

        from integrity_verifier.engine.es_client import validate_outbound_http_url
        ok_url, url_err = validate_outbound_http_url(test_target)
        if not ok_url:
            return {
                "success": False,
                "error": url_err or "Geçersiz hedef URL."
            }

        proxy_url = self.get_proxy_url()
        try:
            if proxy_url:
                handler = urllib.request.ProxyHandler({
                    "http": proxy_url,
                    "https": proxy_url
                })
                opener = urllib.request.build_opener(handler)
            else:
                opener = urllib.request.build_opener()

            req = urllib.request.Request(
                test_target,
                headers={"User-Agent": "SignaP-ProxyTest/1.0"}
            )
            with opener.open(req, timeout=timeout) as response:
                status_code = response.getcode()
                return {
                    "success": True,
                    "status_code": status_code,
                    "proxy_used": proxy_url or "DIRECT",
                    "message": f"Proxy uzerinden baglanti basarili (HTTP {status_code})"
                }
        except Exception as e:
            # If target server responds with non-200 or connection reset, report details
            return {
                "success": False,
                "proxy_used": proxy_url or "DIRECT",
                "error": f"Baglanti basarisiz: {str(e)}"
            }
