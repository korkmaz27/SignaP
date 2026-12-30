"""
Kamu SM (TÜBİTAK UEKAE ESYA) Time Stamp Service Manager.
Coordinates:
- Configuration persistence (data/kamusm/config.json)
- Querying customer balance / credits (-k)
- Epoch timestamping / signing (-z / automatic_timestamper.jar) with retry mechanism
- Verification of timestamp tokens (-c)
- Enterprise Proxy integration
"""

from datetime import datetime, timezone
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from typing import Dict, Any, Optional, List, Tuple


def get_bundled_kamusm_dir() -> str:
    """Returns the canonical path of the trusted bundled Kamu SM directory."""
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.realpath(os.path.join(base_dir, "kamusm"))


def is_allowed_kamusm_jar(jar_path: str) -> bool:
    """
    Validates that a JAR path points to an allowed .jar file inside the
    trusted bundled Kamu SM directory (prevents arbitrary JAR execution).
    """
    if not jar_path or not isinstance(jar_path, str):
        return False
    cleaned = jar_path.strip()
    if not cleaned.lower().endswith(".jar"):
        return False
    try:
        allowed_dir = get_bundled_kamusm_dir()
        real_jar = os.path.realpath(cleaned)
        return os.path.commonpath([allowed_dir, real_jar]) == allowed_dir
    except Exception:
        return False


def inspect_token(file_path: str, zd_path: str) -> Dict[str, Any]:
    """
    Independent look at an RFC 3161 token with openssl: does it cover this file, is its signature intact, who signed
    it and when. It does not check that the signer chains to the Kamu SM root ("signer" is for display).
    """
    out: Dict[str, Any] = {"parsed": False, "imprint_ok": None, "signature_ok": None}

    def run(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["openssl", *args], capture_output=True, timeout=15)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            # The Kamu SM client writes the bare SignedData; put it into the ContentInfo envelope openssl expects.
            with open(zd_path, "rb") as f:
                der = f.read()

            def tlv(tag: int, body: bytes) -> bytes:
                n = len(body)
                ln = bytes([n]) if n < 128 else bytes([0x80 | (n.bit_length() + 7) // 8]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
                return bytes([tag]) + ln + body
            head = 2 + (der[1] & 0x7F if len(der) > 1 and der[1] & 0x80 else 0)
            token = zd_path
            if der[:1] == b"\x30" and der[head:head + 2] == b"\x02\x01":
                token = zd_path = os.path.join(tmp, "wrapped.der")
                with open(token, "wb") as f:
                    f.write(tlv(0x30, bytes.fromhex("06092a864886f70d010702") + tlv(0xA0, der)))
            text = run("ts", "-reply", "-in", zd_path, "-token_in", "-text")
            if text.returncode != 0:
                text = run("ts", "-reply", "-in", zd_path, "-text")
                token = os.path.join(tmp, "token.der")
                run("ts", "-reply", "-in", zd_path, "-token_out", "-out", token)
            body = text.stdout.decode("utf-8", "replace")
            if text.returncode != 0 or "Message data:" not in body:
                return out
            out["parsed"] = True
            algo = re.search(r"Hash Algorithm:\s*(\S+)", body)
            stamp = re.search(r"Time stamp:\s*(.+)", body)
            out["hash_algorithm"] = algo.group(1) if algo else None
            out["time"] = stamp.group(1).strip() if stamp else None
            block = body.split("Message data:", 1)[1].split("Serial number:", 1)[0]
            imprint = "".join(re.sub(r"[^0-9a-f]", "", m) for m in
                              re.findall(r"^\s*[0-9a-f]{4} - ((?:[0-9a-f]{2}[ -]?){1,16})", block, re.M))
            with open(file_path, "rb") as f:
                out["imprint_ok"] = hashlib.new((out["hash_algorithm"] or "sha256").replace("-", ""), f.read()).hexdigest() == imprint
            cert = os.path.join(tmp, "signer.pem")
            sig = run("cms", "-verify", "-inform", "DER", "-in", token, "-noverify", "-signer", cert, "-out", os.path.join(tmp, "o"))
            out["signature_ok"] = sig.returncode == 0
            if os.path.exists(cert) and os.path.getsize(cert):
                out["signer"] = run("x509", "-in", cert, "-noout", "-subject", "-issuer", "-enddate",
                                    "-nameopt", "utf8,sep_comma_plus").stdout.decode("utf-8", "replace").strip()
                key = run("x509", "-in", cert, "-noout", "-text").stdout.decode("utf-8", "replace")
                alg = re.search(r"Public Key Algorithm:\s*(\S+)", key)
                size = re.search(r"Public-Key:\s*\((\d+) bit", key)
                out["signer_key"] = " ".join(m.group(1) for m in (alg, size) if m)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return out


LEGACY_BUNDLED_JAR_ALIASES = {
    "/root/kamusm/lib/tss-client-console-2.0.2.jar": "tss",
    "/root/integrity_verifier/kamusm/lib/tss-client-console-2.0.2.jar": "tss",
    "/root/kamusm/automatic_timestamper.jar": "timestamper",
    "/root/integrity_verifier/kamusm/automatic_timestamper.jar": "timestamper",
}


def resolve_kamusm_jar_path(jar_path: Optional[str]) -> str:
    """
    Resolves a requested Kamu SM JAR path strictly to an allowed bundled JAR.
    Transparently maps legacy default aliases to the bundled JAR inside the
    trusted Kamu SM directory and raises ValueError for any untrusted path.
    """
    if jar_path is None or not str(jar_path).strip():
        return os.path.realpath(find_bundled_kamusm_jar())

    cleaned = str(jar_path).strip()
    alias_kind = LEGACY_BUNDLED_JAR_ALIASES.get(cleaned)
    if alias_kind == "tss":
        return os.path.realpath(find_bundled_kamusm_jar())
    if alias_kind == "timestamper":
        return os.path.realpath(find_bundled_timestamper_jar())

    if not is_allowed_kamusm_jar(cleaned):
        raise ValueError(
            "Güvenlik politikası gereği yalnızca yerleşik Kamu SM dizinindeki onaylı .jar dosyaları kullanılabilir."
        )
    return os.path.realpath(cleaned)


def find_bundled_kamusm_jar() -> str:
    """Finds the bundled tss-client-console jar across standard relative and install paths."""
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates = [
        os.path.join(base_dir, "kamusm", "lib", "tss-client-console-2.0.2.jar"),
        os.path.join(base_dir, "kamusm", "automatic_timestamper.jar"),
        "/opt/signap/integrity_verifier/kamusm/lib/tss-client-console-2.0.2.jar",
        "/root/integrity_verifier/kamusm/lib/tss-client-console-2.0.2.jar",
        "/root/kamusm/lib/tss-client-console-2.0.2.jar"
    ]
    for c in candidates:
        if os.path.exists(c):
            return os.path.abspath(c)
    return candidates[0]


def find_bundled_timestamper_jar() -> str:
    """Finds the bundled automatic_timestamper jar across standard relative and install paths."""
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates = [
        os.path.join(base_dir, "kamusm", "automatic_timestamper.jar"),
        "/opt/signap/integrity_verifier/kamusm/automatic_timestamper.jar",
        "/root/integrity_verifier/kamusm/automatic_timestamper.jar",
        "/root/kamusm/automatic_timestamper.jar"
    ]
    for c in candidates:
        if os.path.exists(c):
            return os.path.abspath(c)
    return candidates[0]


class KamuSmManager:
    def __init__(self, storage_dir: str, default_lib_jar: Optional[str] = None):
        self.storage_dir = os.path.abspath(storage_dir)
        os.makedirs(self.storage_dir, exist_ok=True)
        self.config_file = os.path.join(self.storage_dir, "config.json")
        self.default_lib_jar = default_lib_jar or find_bundled_kamusm_jar()
        self.config = self._load_config()
        if not os.path.exists(self.config.get("lib_jar_path", "")):
            self.config["lib_jar_path"] = self.default_lib_jar
            self._save_config()

    def get_effective_jar(self) -> str:
        configured = self.config.get("lib_jar_path")
        if configured and is_allowed_kamusm_jar(configured) and os.path.exists(configured):
            return os.path.realpath(configured)
        bundled = find_bundled_kamusm_jar()
        if is_allowed_kamusm_jar(bundled) and os.path.exists(bundled):
            return os.path.realpath(bundled)
        return self.default_lib_jar

    def _default_config(self) -> Dict[str, Any]:
        return {
            "enabled": False,
            "tss_url": "http://zd.kamusm.gov.tr",
            "tss_port": 80,
            "customer_no": "",
            "customer_pass": "",
            "hash_algo": "sha-256",
            "lib_jar_path": self.default_lib_jar,
            "last_known_credit": None,
            "last_credit_check": None,
            "last_error": None
        }

    def _load_config(self) -> Dict[str, Any]:
        if not os.path.exists(self.config_file):
            return self._default_config()
        try:
            with open(self.config_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                cfg = self._default_config()
                cfg.update(data)
                # Ensure mock_mode is removed
                cfg.pop("mock_mode", None)
                return cfg
        except Exception:
            return self._default_config()

    def _save_config(self) -> None:
        tmp = self.config_file + ".tmp"
        clean_cfg = dict(self.config)
        clean_cfg.pop("mock_mode", None)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(clean_cfg, f, indent=2, ensure_ascii=False)
        os.replace(tmp, self.config_file)

    def get_config(self, mask_password: bool = True) -> Dict[str, Any]:
        res = dict(self.config)
        if mask_password and res.get("customer_pass"):
            res["customer_pass"] = "********"
            res["password"] = "********"
            res["has_password"] = True
        else:
            res["has_password"] = bool(res.get("customer_pass"))
            res["password"] = res.get("customer_pass", "")
        # Aliases for frontend convenience
        res["url"] = res.get("tss_url")
        res["port"] = res.get("tss_port")
        res["digest_alg"] = res.get("hash_algo")
        res["jar_path"] = res.get("lib_jar_path")
        res["effective_jar"] = self.get_effective_jar()
        res["bundled_jar"] = find_bundled_kamusm_jar()
        res["bundled_timestamper"] = find_bundled_timestamper_jar()
        res["bundled_available"] = os.path.exists(res["bundled_jar"]) and os.path.exists(res["bundled_timestamper"])
        return res

    def update_config(self, new_data: Dict[str, Any]) -> Dict[str, Any]:
        enabled = bool(new_data.get("enabled", False))
        tss_url = str(new_data.get("tss_url") or new_data.get("url") or "http://zd.kamusm.gov.tr").strip()
        port_raw = new_data.get("tss_port") if new_data.get("tss_port") is not None else new_data.get("port", 80)
        tss_port = int(port_raw)
        customer_no = str(new_data.get("customer_no", "")).strip()
        hash_algo = str(new_data.get("hash_algo") or new_data.get("digest_alg") or "sha-256").strip()
        raw_jar_input = new_data.get("lib_jar_path") if "lib_jar_path" in new_data else new_data.get("jar_path")
        lib_jar_path = resolve_kamusm_jar_path(raw_jar_input)

        pw_input = new_data.get("customer_pass") if new_data.get("customer_pass") is not None else new_data.get("password", "")
        if pw_input == "********" and self.config.get("customer_pass"):
            customer_pass = self.config["customer_pass"]
        else:
            customer_pass = str(pw_input)

        self.config["enabled"] = enabled
        self.config["tss_url"] = tss_url
        self.config["tss_port"] = tss_port
        self.config["customer_no"] = customer_no
        self.config["customer_pass"] = customer_pass
        self.config["hash_algo"] = hash_algo
        self.config["lib_jar_path"] = lib_jar_path
        self.config.pop("mock_mode", None)

        self._save_config()
        return self.get_config(mask_password=True)

    def is_enabled(self) -> bool:
        return bool(self.config.get("enabled", False))

    def query_credit(self, proxy_manager: Optional[Any] = None, _mock_for_test: bool = False) -> Dict[str, Any]:
        """
        Executes:
        java -jar <lib_jar> -k <tss_url> <tss_port> <customer_no> <customer_pass> [proxy_args...]
        """
        if not self.config.get("customer_no") or not self.config.get("customer_pass"):
            return {
                "success": False,
                "credit": None,
                "error": "Kamu SM Müşteri No ve Parola tanımlanmamış."
            }

        if _mock_for_test:
            simulated_credit = 4850
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            self.config["last_known_credit"] = simulated_credit
            self.config["last_credit_check"] = now_iso
            self.config["last_error"] = None
            self._save_config()
            return {
                "success": True,
                "credit": simulated_credit,
                "last_credit_check": now_iso
            }

        jar = self.get_effective_jar()
        if not is_allowed_kamusm_jar(jar):
            return {
                "success": False,
                "credit": None,
                "error": "Güvenlik politikası: Yetkisiz JAR yolu reddedildi."
            }
        if not os.path.exists(jar):
            return {
                "success": False,
                "credit": None,
                "error": f"Kamu SM JAR dosyası bulunamadı: {jar}"
            }

        cmd = [
            "java", "-jar", jar, "-k",
            self.config.get("tss_url", "http://zd.kamusm.gov.tr"),
            str(self.config.get("tss_port", 80)),
            self.config.get("customer_no", ""),
            self.config.get("customer_pass", "")
        ]

        if proxy_manager and hasattr(proxy_manager, "get_kamusm_proxy_args"):
            cmd.extend(proxy_manager.get_kamusm_proxy_args())

        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=15.0
            )
            stdout = res.stdout or ""
            stderr = res.stderr or ""
            combined = stdout + "\n" + stderr

            # Search for integer credit in output
            # TssClientConsole prints just the number on stdout when successful
            digits = re.findall(r"\b\d+\b", stdout.strip())
            if res.returncode == 0 and digits:
                credit = int(digits[-1])
                now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                self.config["last_known_credit"] = credit
                self.config["last_credit_check"] = now_iso
                self.config["last_error"] = None
                self._save_config()
                return {
                    "success": True,
                    "credit": credit,
                    "last_credit_check": now_iso
                }
            else:
                err_msg = "Zaman damgası kredisi sorgulanamadı."
                if "Password uzunlugu en az 8 karakter olmali" in combined:
                    err_msg = "Kamu SM Parola uzunluğu en az 8 karakter olmalıdır."
                elif "500" in combined or "Zaman damgasi kredisi sorgulanamadi" in combined:
                    err_msg = "Kamu SM kimlik doğrulama hatası veya sunucu yanıt vermedi (HTTP 500 - Müşteri No veya Parola geçersiz)."
                elif "Connection refused" in combined:
                    err_msg = "Kamu SM sunucusuna bağlanılamadı (Connection refused). Proxy ayarlarınızı kontrol ediniz."
                elif "UnknownHostException" in combined:
                    err_msg = "Kamu SM sunucu adresi çözümlenemedi (DNS / Host hatası)."
                elif stderr.strip():
                    non_log_lines = [l for l in stderr.strip().splitlines() if l.strip() and not l.startswith("log4j:")]
                    err_msg = f"Kamu SM Hatası: {non_log_lines[-1] if non_log_lines else stderr.strip()}"
                elif stdout.strip():
                    err_msg = f"Kamu SM Hatası: {stdout.strip().splitlines()[-1]}"

                now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                self.config["last_error"] = err_msg
                self.config["last_known_credit"] = None
                self._save_config()
                return {
                    "success": False,
                    "credit": None,
                    "error": err_msg
                }
        except subprocess.TimeoutExpired:
            err = "Kamu SM sunucu yanıt zaman aşımı (15 saniye)."
            self.config["last_error"] = err
            self.config["last_known_credit"] = None
            self._save_config()
            return {"success": False, "credit": None, "error": err}
        except Exception as e:
            err = f"Komut çalıştırma hatası: {str(e)}"
            self.config["last_error"] = err
            self.config["last_known_credit"] = None
            self._save_config()
            return {"success": False, "credit": None, "error": err}

    def sign_epoch_file(
        self,
        epoch_file_path: str,
        output_dir: Optional[str] = None,
        proxy_manager: Optional[Any] = None,
        max_retries: int = 3,
        retry_delay_seconds: float = 1.0,
        _mock_for_test: bool = False
    ) -> Dict[str, Any]:
        """
        Signs an epoch JSON file and generates a corresponding .zd timestamp file.
        Uses chained retries if network or temporary errors occur.
        """
        if not os.path.exists(epoch_file_path):
            return {"success": False, "error": f"Epoch dosyasi bulunamadi: {epoch_file_path}"}

        filename = os.path.basename(epoch_file_path)
        dest_dir = output_dir or os.path.dirname(epoch_file_path)
        os.makedirs(dest_dir, exist_ok=True)
        expected_zd_path = os.path.join(dest_dir, f"{filename}.zd")
        same_dir_zd_path = f"{epoch_file_path}.zd"

        if _mock_for_test:
            try:
                with open(epoch_file_path, "rb") as ef:
                    content_hash = hashlib.sha256(ef.read()).hexdigest()
                now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                mock_zd_payload = {
                    "provider": "TEST - sahte zaman damgası (Kamu SM değil)",
                    "status": "GRANTED",
                    "hash_algorithm": self.config.get("hash_algo", "sha-256"),
                    "message_imprint": content_hash,
                    "timestamp": now_iso,
                    "token_type": "RFC3161_ASN1_MOCK",
                    "mock_signature": hashlib.sha256((content_hash + now_iso).encode("utf-8")).hexdigest()
                }
                with open(expected_zd_path, "w", encoding="utf-8") as zf:
                    json.dump(mock_zd_payload, zf, indent=2, ensure_ascii=False)

                if self.config.get("last_known_credit") is not None and self.config["last_known_credit"] > 0:
                    self.config["last_known_credit"] -= 1
                    self._save_config()

                return {
                    "success": True,
                    "zd_file": expected_zd_path,
                    "retries": 0,
                    "mock": True
                }
            except Exception as e:
                return {"success": False, "error": f"Mock imza olusturulamadi: {str(e)}"}

        jar = self.get_effective_jar()
        if not is_allowed_kamusm_jar(jar):
            return {"success": False, "error": "Güvenlik politikası: Yetkisiz JAR yolu reddedildi."}
        if not os.path.exists(jar):
            return {"success": False, "error": f"Kamu SM JAR dosyasi bulunamadi: {jar}"}

        cmd = [
            "java", "-jar", jar, "-z",
            epoch_file_path,
            self.config.get("tss_url", "http://zd.kamusm.gov.tr"),
            str(self.config.get("tss_port", 80)),
            self.config.get("customer_no", ""),
            self.config.get("customer_pass", ""),
        ]
        # The client's help text shows [digest] before [proxy], but tss-client-console 2.0.2 then reads the proxy
        # address as a port number and crashes before sending anything. Proxy first, digest last works.
        if proxy_manager and hasattr(proxy_manager, "get_kamusm_proxy_args"):
            cmd.extend(proxy_manager.get_kamusm_proxy_args())
        cmd.append(self.config.get("hash_algo", "sha-256"))

        last_error = None
        for attempt in range(1, max_retries + 1):
            try:
                res = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=20.0
                )
                if os.path.exists(same_dir_zd_path):
                    if same_dir_zd_path != expected_zd_path:
                        shutil.move(same_dir_zd_path, expected_zd_path)
                    if self.config.get("last_known_credit") is not None and self.config["last_known_credit"] > 0:
                        self.config["last_known_credit"] -= 1
                        self._save_config()
                    return {
                        "success": True,
                        "zd_file": expected_zd_path,
                        "retries": attempt - 1
                    }
                last_error = res.stderr or res.stdout or f"Zaman damgasi dosyasi olusmadi (cikis kodu: {res.returncode})"
            except Exception as e:
                last_error = str(e)

            # Retry at once only when nothing can have been granted. If the server answered but the client failed
            # on the answer, every retry would spend another credit.
            if not any(w in (last_error or "") for w in ("ConnectException", "UnknownHostException", "NoRouteToHost",
                                                         "Connection refused", "Connection timed out")):
                return {"success": False, "retries": attempt - 1, "credit_may_be_spent": True,
                        "error": f"Kamu SM mühürlemesi başarısız: {last_error}"}
            if attempt < max_retries:
                time.sleep(retry_delay_seconds)

        return {
            "success": False,
            "error": f"{max_retries} deneme sonrasinda Kamu SM mühürlemesi basarisiz: {last_error}",
            "retries": max_retries
        }

    def verify_epoch_file(self, epoch_file_path: str, zd_file_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Verifies timestamp validity using:
        java -jar <lib_jar> -c <epoch_file> <zd_file>
        """
        if not os.path.exists(epoch_file_path):
            return {
                "valid": False,
                "status": "NOT_FOUND",
                "message": f"Epoch dosyasi bulunamadi: {epoch_file_path}"
            }

        zd_path = zd_file_path or f"{epoch_file_path}.zd"
        if not os.path.exists(zd_path):
            # Check in same directory or epochs directory
            alt_zd = os.path.join(os.path.dirname(epoch_file_path), os.path.basename(epoch_file_path) + ".zd")
            if os.path.exists(alt_zd):
                zd_path = alt_zd
            else:
                return {
                    "valid": False,
                    "status": "PENDING_OR_MISSING",
                    "message": "Kamu SM zaman damgası (.zd) dosyası mevcut değil (Henüz mühürlenmemiş veya kapsam dışı)."
                }

        # Check if it's a mock timestamp file
        try:
            with open(zd_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if data.get("token_type") == "RFC3161_ASN1_MOCK" and "message_imprint" in data:
                    with open(epoch_file_path, "rb") as ef:
                        real_hash = hashlib.sha256(ef.read()).hexdigest()
                    if real_hash == data["message_imprint"]:
                        return {
                            "valid": True,
                            "status": "VERIFIED",
                            "test_token": True,
                            "timestamp": data.get("timestamp"),
                            "provider": data.get("provider", "Kamu SM"),
                            "details": "TEST zaman damgası geçerli (gerçek Kamu SM damgası DEĞİL; yalnızca test/lab)"
                        }
                    else:
                        return {
                            "valid": False,
                            "status": "TAMPERED",
                            "details": "Kamu SM Zaman Damgası İhlali: Dosya özeti damga içeriği ile uyuşmuyor!"
                        }
        except Exception:
            pass

        jar = self.get_effective_jar()
        if not is_allowed_kamusm_jar(jar):
            return {
                "valid": False,
                "status": "INVALID_JAR",
                "details": "Güvenlik politikası: Yetkisiz JAR yolu reddedildi."
            }
        if not os.path.exists(jar):
            return {
                "valid": False,
                "status": "JAR_NOT_FOUND",
                "details": f"Kamu SM dogrulama kütüphanesi bulunamadi: {jar}"
            }

        cmd = ["java", "-jar", jar, "-c", epoch_file_path, zd_path]
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=15.0
            )
            stdout = res.stdout or ""
            stderr = res.stderr or ""
            combined = stdout + "\n" + stderr
            low = combined.lower()
            # The client may exit with 0 after an error ("... okurken hata ..."), so errors win and "ok" is not enough.
            failed = any(w in low for w in ("hata", "error", "exception", "gecersiz", "gecerli degil"))
            token = inspect_token(epoch_file_path, zd_path)
            if token.get("imprint_ok") is False:
                return {"valid": False, "status": "TAMPERED",
                        "details": "Kamu SM Zaman Damgası İhlali: Dosya özeti damga içeriği ile uyuşmuyor!"}
            if res.returncode == 0 and not failed and "zaman damgasi gecerli" in low:
                return {
                    "valid": True,
                    "status": "VERIFIED",
                    "details": "Kamu SM Nitelikli Zaman Damgası GEÇERLİ (TÜBİTAK UEKAE ESYA)"
                }
            else:
                return {
                    "valid": False,
                    "status": "FAILED",
                    "details": f"Zaman damgası doğrulama başarısız: {stdout.strip() or stderr.strip()}"
                }
        except Exception as e:
            return {
                "valid": False,
                "status": "ERROR",
                "details": f"Doğrulama işlemi sırasında hata: {str(e)}"
            }
