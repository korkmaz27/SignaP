"""
Elasticsearch 9.x (9.5.x reference) Client and PIT Manager.
Implements:
- Point-in-Time (PIT) and search_after pagination for deterministic reading.
- Enforcement of allow_partial_search_results=false to prevent partial shard reads.
- Data Stream / Alias querying (tier-agnostic: hot, warm, cold, frozen/searchable snapshots).
- Automatic detection and retry of PIT invalidation caused by ILM index migration/snapshot mounts.
- ILM retention policy inspection (delete phase min_age).
- Detection and counting of out-of-scope events (events bypassing collection layer without integrity fields).
- Built-in MockElasticsearchCluster for testing and simulation.
"""

from datetime import datetime, timezone
import fnmatch
import ipaddress
import json
import re
import time
import urllib.parse
import urllib.request
import urllib.error
from typing import Dict, Any, List, Optional, Tuple


def validate_outbound_http_url(url: str) -> Tuple[bool, Optional[str]]:
    """
    Validates outbound HTTP/HTTPS URLs against unsafe schemes (e.g. file://, gopher://)
    and cloud metadata link-local addresses (169.254.0.0/16, fe80::/10) while permitting
    standard enterprise LAN and localhost endpoints.
    """
    if not url or not isinstance(url, str):
        return False, "Geçerli bir URL adresi belirtilmedi."
    cleaned = url.strip()
    try:
        parsed = urllib.parse.urlparse(cleaned)
    except Exception:
        return False, "URL formatı geçersiz."

    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"Güvenlik politikası: Yalnızca http:// ve https:// protokollerine izin verilir (geçersiz şema: {parsed.scheme or 'yok'})."

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return False, "URL içinde geçerli bir sunucu adı (host) bulunamadı."

    if hostname in ("metadata.google.internal", "metadata.goog", "169.254.169.254"):
        return False, "Güvenlik politikası: Bulut metadata uç noktasına erişim engellendi."

    try:
        ip_obj = ipaddress.ip_address(hostname)
        if ip_obj.is_link_local:
            return False, "Güvenlik politikası: Link-local (169.254.x.x / fe80::) adreslerine erişim engellendi."
    except ValueError:
        pass

    return True, None


class ElasticsearchAccessException(Exception):
    """Raised when Elasticsearch is unreachable or shard failure occurs with allow_partial_search_results=false."""
    pass


class PITInvalidatedException(Exception):
    """Raised when an active PIT becomes invalid due to ILM lifecycle transition or timeout."""
    pass


class IElasticsearchClient:
    """Interface for Elasticsearch 9.5 integrity operations."""

    def open_pit(self, target: str, keep_alive: str = "5m") -> str:
        pass

    def close_pit(self, pit_id: str) -> None:
        pass

    def search_events_with_pit(
        self,
        target: str,
        pit_id: str,
        query: Dict[str, Any],
        sort_fields: List[Dict[str, str]],
        size: int = 1000,
        search_after: Optional[List[Any]] = None,
        source_includes: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        pass

    def get_ilm_retention_days(self, data_stream: str) -> Optional[int]:
        pass

    def count_out_of_scope_events(self, data_stream: str, start_time: str, end_time: str) -> int:
        pass

    def search_query(
        self,
        target: str = "*",
        query_text: str = "",
        source_filter: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        size: int = 50
    ) -> Dict[str, Any]:
        pass

    def test_connection(self) -> Dict[str, Any]:
        pass

    def list_indices(self, include_system: bool = False) -> List[Dict[str, Any]]:
        pass


class UnconfiguredElasticsearchClient(IElasticsearchClient):
    """
    Used outside demo mode when no working Elasticsearch connection exists.
    Every data access fails with ElasticsearchAccessException, so a verification
    can never succeed against made-up data (fail closed).
    """

    def __init__(self, reason: str = "Elasticsearch bağlantısı yapılandırılmamış veya etkin değil."):
        self.reason = reason

    def _fail(self, *args, **kwargs):
        raise ElasticsearchAccessException(self.reason)

    open_pit = close_pit = search_events_with_pit = _fail
    get_ilm_retention_days = count_out_of_scope_events = search_query = list_indices = _fail

    def test_connection(self) -> Dict[str, Any]:
        return {"success": False, "status": "ERROR", "error": self.reason}


class MockElasticsearchCluster(IElasticsearchClient):
    """
    In-memory simulation of Elasticsearch 9.5 cluster.
    Supports tiering simulation, ILM transitions, shard failures, and PIT invalidations.
    """

    def __init__(self):
        # docs: list of dicts
        self.documents: List[Dict[str, Any]] = []
        self._pits: Dict[str, Dict[str, Any]] = {}
        self._pit_counter = 0
        self.ilm_retention_days: Optional[int] = 365 # Default 1 year retention

        # Fault injection controls
        self.simulate_shard_failure: bool = False
        self.simulate_pit_invalidation_on_call: Optional[int] = None
        self._search_call_count = 0

    def add_document(self, doc: Dict[str, Any]) -> None:
        self.documents.append(dict(doc))

    def open_pit(self, target: str, keep_alive: str = "5m") -> str:
        self._pit_counter += 1
        pit_id = f"mock_pit_{self._pit_counter}_{int(time.time()*1000)}"
        self._pits[pit_id] = {
            "target": target,
            "created_at": time.time(),
            "valid": True
        }
        return pit_id

    def close_pit(self, pit_id: str) -> None:
        self._pits.pop(pit_id, None)

    def search_events_with_pit(
        self,
        target: str,
        pit_id: str,
        query: Dict[str, Any],
        sort_fields: List[Dict[str, str]],
        size: int = 1000,
        search_after: Optional[List[Any]] = None,
        source_includes: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        self._search_call_count += 1

        if self.simulate_shard_failure:
            raise ElasticsearchAccessException(
                "Elasticsearch shard failure (allow_partial_search_results=false): snapshot repository or frozen node unreachable"
            )

        if self.simulate_pit_invalidation_on_call and self._search_call_count == self.simulate_pit_invalidation_on_call:
            # Simulate ILM searchable snapshot mount invalidating active PIT
            self._pits.pop(pit_id, None)
            raise PITInvalidatedException(
                "SearchContextMissingException: PIT has been invalidated by ILM tier transition/snapshot mount"
            )

        if pit_id not in self._pits:
            raise PITInvalidatedException(f"PIT not found or expired: {pit_id}")

        # Filter documents based on query
        filtered = []
        source_filter = query.get("source")
        min_offset = query.get("min_offset")
        max_offset = query.get("max_offset")

        for d in self.documents:
            # Check source
            d_source = d.get("integrity", {}).get("source")
            d_seq = d.get("integrity", {}).get("seq")

            if source_filter and d_source != source_filter:
                continue
            if min_offset is not None and (d_seq is None or d_seq < min_offset):
                continue
            if max_offset is not None and (d_seq is None or d_seq > max_offset):
                continue

            filtered.append(d)

        # Sort documents deterministically by integrity.source and integrity.seq
        filtered.sort(key=lambda x: (
            x.get("integrity", {}).get("source", ""),
            x.get("integrity", {}).get("seq", 0)
        ))

        # Handle search_after
        start_idx = 0
        if search_after:
            last_source, last_seq = search_after
            for i, d in enumerate(filtered):
                cur_source = d.get("integrity", {}).get("source", "")
                cur_seq = d.get("integrity", {}).get("seq", 0)
                if (cur_source, cur_seq) > (last_source, last_seq):
                    start_idx = i
                    break
            else:
                start_idx = len(filtered)

        paged_docs = filtered[start_idx : start_idx + size]

        hits = []
        for d in paged_docs:
            sort_val = [
                d.get("integrity", {}).get("source", ""),
                d.get("integrity", {}).get("seq", 0)
            ]
            hits.append({"_source": d, "sort": sort_val})

        return {
            "pit_id": pit_id,
            "hits": {
                "total": {"value": len(filtered)},
                "hits": hits
            }
        }

    def get_ilm_retention_days(self, data_stream: str) -> Optional[int]:
        return self.ilm_retention_days

    def count_out_of_scope_events(self, data_stream: str, start_time: str, end_time: str) -> int:
        count = 0
        for d in self.documents:
            ts = d.get("@timestamp")
            if not ts:
                continue
            if start_time <= ts <= end_time:
                if "integrity" not in d or "seq" not in d["integrity"]:
                    count += 1
        return count

    def test_connection(self) -> Dict[str, Any]:
        return {
            "success": True,
            "cluster_name": "signap-es-cluster",
            "version": "9.5.1",
            "status": "CONNECTED",
            "health": "green",
            "document_count": len(self.documents),
            "latency_ms": 1.2
        }

    def list_indices(self, include_system: bool = False) -> List[Dict[str, Any]]:
        counts: Dict[str, int] = {}
        for d in self.documents:
            idx_name = d.get("_index")
            if not idx_name:
                src = d.get("integrity", {}).get("source", "audit-events")
                idx_name = src.split(":")[0] if src else "audit-events"
            if not include_system and str(idx_name).startswith("."):
                continue
            counts[idx_name] = counts.get(idx_name, 0) + 1

        if not counts:
            counts["audit-events"] = 0

        return [
            {
                "name": name,
                "type": "index",
                "health": "green",
                "docs_count": count,
                "store_size": "",
                "status": "open"
            }
            for name, count in sorted(counts.items())
        ]

    def search_query(
        self,
        target: str = "*",
        query_text: str = "",
        source_filter: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        size: int = 50
    ) -> Dict[str, Any]:
        matching = []
        q_lower = query_text.strip().lower() if query_text else ""
        terms = []
        if q_lower:
            cleaned = q_lower.replace("and", " ").replace("or", " ").replace(":", " ").replace('"', ' ')
            terms = [t for t in cleaned.split() if t]

        raw_target = (target or "*").strip()
        target_patterns = [p.strip() for p in raw_target.split(",") if p.strip()]
        filter_by_target = bool(target_patterns) and not any(p in ("*", "_all") for p in target_patterns)

        for d in self.documents:
            doc_index = d.get("_index") or (d.get("integrity", {}).get("source", "audit-events").split(":")[0] or "audit-events")
            if filter_by_target:
                if not any(fnmatch.fnmatch(doc_index, pat) for pat in target_patterns):
                    continue

            ts = d.get("@timestamp") or d.get("logappend_time", "")
            if start_time and ts and ts < start_time:
                continue
            if end_time and ts and ts > end_time:
                continue

            d_source = d.get("integrity", {}).get("source", "")
            if source_filter and source_filter != "*" and source_filter not in d_source:
                continue

            if terms:
                doc_str = (
                    json.dumps(d.get("event", {})) + " " +
                    str(d.get("event", {}).get("original", "")) + " " +
                    str(d.get("_offset", "")) + " " +
                    str(d_source) + " " +
                    str(doc_index)
                ).lower()
                if not all(term in doc_str for term in terms):
                    continue

            matching.append((doc_index, d))

        matching.sort(key=lambda x: x[1].get("_offset", 0), reverse=True)

        return {
            "total": len(matching),
            "hits": [
                {
                    "_id": f"mock_{doc.get('_offset', i)}",
                    "_index": doc_idx,
                    "_source": doc
                }
                for i, (doc_idx, doc) in enumerate(matching[:size])
            ]
        }


_WINDOW_QUERY_KEYS = {"source", "min_offset", "max_offset"}


def to_es_query_dsl(query: Dict[str, Any]) -> Dict[str, Any]:
    """
    Translates the engine's internal window query
    ({"source": ..., "min_offset": ..., "max_offset": ...}) into Elasticsearch Query DSL.

    The internal form is understood by MockElasticsearchCluster only; sending it to a
    real cluster fails with "unknown query [source]". Queries that are already DSL
    (any key outside the internal keys) are returned unchanged.
    """
    if not query:
        return {"match_all": {}}
    if not set(query.keys()) <= _WINDOW_QUERY_KEYS:
        return query

    filters: List[Dict[str, Any]] = []
    source = query.get("source")
    if source:
        filters.append({"term": {"integrity.source": source}})

    seq_range: Dict[str, Any] = {}
    if query.get("min_offset") is not None:
        seq_range["gte"] = query["min_offset"]
    if query.get("max_offset") is not None:
        seq_range["lte"] = query["max_offset"]
    if seq_range:
        filters.append({"range": {"integrity.seq": seq_range}})

    if not filters:
        return {"match_all": {}}
    return {"bool": {"filter": filters}}


class ElasticsearchClient(IElasticsearchClient):
    """
    Production Elasticsearch 9.5 client using standard library urllib.
    """

    def __init__(
        self,
        endpoint_url: str,
        api_key: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        timeout: int = 10,
        ssl_verify: bool = True,
        proxy_manager: Optional[Any] = None
    ):
        self.endpoint_url = (endpoint_url or "").rstrip("/")
        self.api_key = api_key
        self.username = username
        self.password = password
        self.timeout = timeout
        self.ssl_verify = ssl_verify
        self.proxy_manager = proxy_manager

    def _get_headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"ApiKey {self.api_key}"
        elif self.username and self.password:
            import base64
            auth = base64.b64encode(f"{self.username}:{self.password}".encode()).decode()
            headers["Authorization"] = f"Basic {auth}"
        return headers

    def _http_request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None, timeout: Optional[int] = None) -> Dict[str, Any]:
        ok_url, url_err = validate_outbound_http_url(self.endpoint_url)
        if not ok_url:
            raise ElasticsearchAccessException(url_err or "Geçersiz Elasticsearch Endpoint URL.")

        url = f"{self.endpoint_url}/{path.lstrip('/')}"
        data = json.dumps(body).encode("utf-8") if body else None
        req = urllib.request.Request(url, data=data, headers=self._get_headers(), method=method)

        import ssl
        context = ssl.create_default_context()
        if not self.ssl_verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

        handlers: List[Any] = [urllib.request.HTTPSHandler(context=context)]
        if self.proxy_manager and hasattr(self.proxy_manager, "urllib_handler"):
            handlers.append(self.proxy_manager.urllib_handler(self.endpoint_url))

        opener = urllib.request.build_opener(*handlers)
        req_timeout = timeout or self.timeout or 10

        try:
            with opener.open(req, timeout=req_timeout) as resp:
                res_bytes = resp.read()
                return json.loads(res_bytes.decode("utf-8")) if res_bytes else {}
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")
            if "SearchContextMissingException" in err_body or (e.code == 404 and "_pit" in path):
                raise PITInvalidatedException(f"PIT Invalidated: {err_body}")

            if e.code == 401:
                raise ElasticsearchAccessException("Kimlik doğrulama başarısız (HTTP 401 Unauthorized). Lütfen API Anahtarınızı veya Kullanıcı Adı/Parolanızı kontrol edin.")
            elif e.code == 403:
                raise ElasticsearchAccessException("Yetkilendirme hatası (HTTP 403 Forbidden). Belirtilen kimliğin bu küme üzerinde yeterli yetkisi bulunmuyor.")

            try:
                err_json = json.loads(err_body)
                err = err_json.get("error", {})
                roots = [str(r.get("reason")) for r in err.get("root_cause") or [] if r.get("reason")] if isinstance(err, dict) else []
                reason = " / ".join(dict.fromkeys(([str(err["reason"])] if err.get("reason") else []) + roots)) or err
                if reason:
                    raise ElasticsearchAccessException(f"Elasticsearch Hatası (HTTP {e.code}): {reason}")
            except (json.JSONDecodeError, AttributeError):
                pass
            raise ElasticsearchAccessException(f"Elasticsearch HTTP Hatası {e.code}: {err_body[:200]}")
        except urllib.error.URLError as e:
            reason_str = str(e.reason)
            if "111" in reason_str or "Connection refused" in reason_str:
                raise ElasticsearchAccessException(f"Sunucuya bağlanılamadı ({self.endpoint_url}): Bağlantı reddedildi (Connection Refused). Portun açık ve servisin çalıştığından emin olun.")
            elif "timed out" in reason_str.lower() or "timeout" in reason_str.lower():
                raise ElasticsearchAccessException(f"Bağlantı zaman aşımına uğradı ({self.endpoint_url}): Sunucu yanıt vermedi.")
            elif "name or service not known" in reason_str.lower() or "nodename nor servname provided" in reason_str.lower():
                raise ElasticsearchAccessException(f"Alan adı çözümlenemedi (DNS Hatası): {self.endpoint_url}")
            raise ElasticsearchAccessException(f"Bağlantı kurulamadı: {reason_str}")
        except Exception as e:
            raise ElasticsearchAccessException(f"İstek gerçekleştirilemedi: {str(e)}")

    def open_pit(self, target: str, keep_alive: str = "5m") -> str:
        path = f"{target}/_pit?keep_alive={keep_alive}"
        resp = self._http_request("POST", path)
        return resp["id"]

    def close_pit(self, pit_id: str) -> None:
        try:
            self._http_request("DELETE", "_pit", {"id": pit_id})
        except Exception:
            pass

    def search_events_with_pit(
        self,
        target: str,
        pit_id: str,
        query: Dict[str, Any],
        sort_fields: List[Dict[str, str]],
        size: int = 1000,
        search_after: Optional[List[Any]] = None,
        source_includes: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        body = {
            "size": size,
            "query": to_es_query_dsl(query),
            "pit": {"id": pit_id, "keep_alive": "5m"},
            "sort": sort_fields
        }
        if search_after:
            body["search_after"] = search_after
        if source_includes:
            body["_source"] = {"includes": source_includes}
        body["track_total_hits"] = False

        # allow_partial_search_results is a URL parameter; Elasticsearch rejects it in the body
        # ("Unknown key for a VALUE_BOOLEAN in [allow_partial_search_results]").
        return self._http_request("POST", "_search?allow_partial_search_results=false", body)

    def get_ilm_retention_days(self, data_stream: str) -> Optional[int]:
        # Query ILM policy for the data stream
        try:
            resp = self._http_request("GET", f"_data_stream/{data_stream}")
            indices = resp.get("data_streams", [{}])[0].get("indices", [])
            if not indices:
                return None
            first_index = indices[0].get("index_name")
            ilm_resp = self._http_request("GET", f"{first_index}/_ilm/explain")
            policy_name = ilm_resp.get("indices", {}).get(first_index, {}).get("policy")
            if not policy_name:
                return None
            policy_def = self._http_request("GET", f"_ilm/policy/{policy_name}")
            delete_phase = policy_def.get(policy_name, {}).get("policy", {}).get("phases", {}).get("delete", {})
            min_age_str = delete_phase.get("min_age", "365d")
            # Parse days
            if min_age_str.endswith("d"):
                return int(min_age_str[:-1])
            return 365
        except Exception:
            return None

    def count_out_of_scope_events(self, data_stream: str, start_time: str, end_time: str) -> int:
        body = {
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": start_time, "lte": end_time}}}
                    ],
                    "must_not": [
                        {"exists": {"field": "integrity.seq"}}
                    ]
                }
            }
        }
        try:
            resp = self._http_request("POST", f"{data_stream}/_count", body)
            return int(resp["count"])
        except ElasticsearchAccessException:
            raise
        except Exception as e:
            raise ElasticsearchAccessException(f"Mühürsüz kayıt sayımı yapılamadı: {e}")

    def test_connection(self) -> Dict[str, Any]:
        if not self.endpoint_url:
            return {
                "success": False,
                "error": "Elasticsearch Endpoint URL adresi belirtilmedi.",
                "status": "DISCONNECTED",
                "health": "red"
            }
        try:
            info = self._http_request("GET", "", timeout=10)
            if not isinstance(info, dict) or ("version" not in info and "tagline" not in info and "name" not in info):
                return {
                    "success": False,
                    "error": f"Endpoint geçerli bir Elasticsearch API yanıtı döndürmedi: {str(info)[:150]}",
                    "status": "DISCONNECTED",
                    "health": "red"
                }
            cluster_name = info.get("cluster_name") or info.get("name") or "elasticsearch"
            version_val = info.get("version", {})
            version = version_val.get("number", "Bilinmiyor") if isinstance(version_val, dict) else str(version_val)
            health = "green"
            try:
                health_info = self._http_request("GET", "_cluster/health", timeout=5)
                health = health_info.get("status", "green")
            except Exception:
                pass
            return {
                "success": True,
                "cluster_name": cluster_name,
                "version": version,
                "status": "CONNECTED",
                "health": health
            }
        except ElasticsearchAccessException as e:
            return {
                "success": False,
                "error": str(e),
                "status": "DISCONNECTED",
                "health": "red"
            }
        except Exception as e:
            return {
                "success": False,
                "error": f"Elasticsearch sunucusuna erişilemedi: {str(e)}",
                "status": "DISCONNECTED",
                "health": "red"
            }

    def list_indices(self, include_system: bool = False) -> List[Dict[str, Any]]:
        if not self.endpoint_url:
            raise ElasticsearchAccessException("Elasticsearch Endpoint URL adresi belirtilmedi.")

        indices_map: Dict[str, Dict[str, Any]] = {}

        # 1. Fetch standard indices via _cat/indices
        cat_resp = self._http_request(
            "GET",
            "_cat/indices?format=json&h=index,health,status,docs.count,store.size&s=index",
            timeout=10
        )
        if isinstance(cat_resp, list):
            for row in cat_resp:
                if not isinstance(row, dict):
                    continue
                name = str(row.get("index") or "").strip()
                if not name:
                    continue
                if not include_system and name.startswith("."):
                    continue
                docs_raw = row.get("docs.count")
                try:
                    docs_count = int(docs_raw) if docs_raw not in (None, "") else None
                except (ValueError, TypeError):
                    docs_count = None
                indices_map[name] = {
                    "name": name,
                    "type": "index",
                    "health": str(row.get("health") or "unknown").lower(),
                    "docs_count": docs_count,
                    "store_size": str(row.get("store.size") or ""),
                    "status": str(row.get("status") or "open").lower()
                }

        # 2. Best-effort fetch of Data Streams (Elasticsearch 7.9+ / 8.x / 9.x)
        try:
            ds_resp = self._http_request("GET", "_data_stream", timeout=5)
            if isinstance(ds_resp, dict):
                for ds in ds_resp.get("data_streams", []):
                    if not isinstance(ds, dict):
                        continue
                    ds_name = str(ds.get("name") or "").strip()
                    if not ds_name:
                        continue
                    if not include_system and (ds_name.startswith(".") or ds.get("system") or ds.get("hidden")):
                        continue
                    if ds_name not in indices_map:
                        indices_map[ds_name] = {
                            "name": ds_name,
                            "type": "data_stream",
                            "health": str(ds.get("status") or "green").lower(),
                            "docs_count": None,
                            "store_size": "",
                            "status": "open"
                        }
        except Exception:
            pass

        return sorted(indices_map.values(), key=lambda x: x["name"])

    def search_query(
        self,
        target: str = "*",
        query_text: str = "",
        source_filter: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        size: int = 50
    ) -> Dict[str, Any]:
        must_clauses = []
        if start_time or end_time:
            range_clause = {}
            if start_time:
                range_clause["gte"] = start_time
            if end_time:
                range_clause["lte"] = end_time
            must_clauses.append({"range": {"@timestamp": range_clause}})

        if query_text and query_text.strip():
            # same language as the Kibana search bar; dates in the query are Türkiye time like the rest of the UI
            must_clauses.append({"kql": {"query": query_text.strip(), "time_zone": "+03:00"}})
        else:
            must_clauses.append({"match_all": {}})

        filter_clauses = []
        if source_filter and source_filter != "*":
            filter_clauses.append({"prefix": {"integrity.source": source_filter}})

        body = {
            "size": size,
            "query": {
                "bool": {
                    "must": must_clauses,
                    "filter": filter_clauses
                }
            },
            "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}]
        }
        cleaned_parts = [p.strip() for p in (target or "").split(",") if p.strip()]
        target_index = ",".join(cleaned_parts) if cleaned_parts else "_all"
        encoded_target = urllib.parse.quote(target_index, safe=",*-_.")
        try:
            resp = self._http_request("POST", f"{encoded_target}/_search", body)
        except ElasticsearchAccessException as e:
            if "unknown query [kql]" not in str(e):
                raise
            # Elasticsearch before 9.x has no KQL query: closest Lucene form (operators in capitals, AND by default)
            for i, clause in enumerate(must_clauses):
                if "kql" in clause:
                    must_clauses[i] = {"query_string": {"query": kql_to_lucene(query_text.strip()), "default_operator": "AND"}}
            resp = self._http_request("POST", f"{encoded_target}/_search", body)
        raw_hits = resp.get("hits", {}).get("hits", [])
        total_val = resp.get("hits", {}).get("total", {})
        total = total_val.get("value", len(raw_hits)) if isinstance(total_val, dict) else int(total_val)
        return {
            "total": total,
            "total_is_lower_bound": isinstance(total_val, dict) and total_val.get("relation") == "gte",
            "hits": raw_hits
        }


def kql_to_lucene(text: str) -> str:
    """Upper-cases and/or/not and closes up "field : value", leaving quoted text untouched."""
    parts = re.split(r'("(?:\\.|[^"\\])*")', text)
    for i in range(0, len(parts), 2):
        parts[i] = re.sub(r"\b(and|or|not)\b", lambda m: m.group(1).upper(), parts[i], flags=re.I)
        parts[i] = re.sub(r"\s*:\s*", ":", parts[i])
    return "".join(parts)


def fetch_window_events_robust(
    client: IElasticsearchClient,
    target: str,
    source_filter: str,
    first_offset: int,
    last_offset: int,
    batch_size: int = 1000,
    max_retries: int = 3,
    source_includes: Optional[List[str]] = None
) -> List[Dict[str, Any]]:
    """
    Robustly fetches events for a window using PIT and search_after.
    If PIT is invalidated by ILM tier transition/searchable snapshot mount,
    retries from scratch with a fresh PIT up to max_retries without flagging corruption.
    """
    retries = 0
    sort_fields = [
        {"integrity.source": "asc"},
        {"integrity.seq": "asc"}
    ]
    query = {
        "source": source_filter,
        "min_offset": first_offset,
        "max_offset": last_offset
    }

    while retries <= max_retries:
        pit_id = None
        events: List[Dict[str, Any]] = []
        search_after = None

        try:
            pit_id = client.open_pit(target, keep_alive="5m")
            while True:
                resp = client.search_events_with_pit(
                    target=target,
                    pit_id=pit_id,
                    query=query,
                    sort_fields=sort_fields,
                    size=batch_size,
                    search_after=search_after,
                    **({"source_includes": source_includes} if source_includes else {})
                )
                hits = resp.get("hits", {}).get("hits", [])
                if not hits:
                    break

                for h in hits:
                    events.append(h["_source"])

                search_after = hits[-1]["sort"]
                if len(hits) < batch_size:
                    break

            return events

        except PITInvalidatedException:
            retries += 1
            if retries > max_retries:
                raise ElasticsearchAccessException(
                    f"PIT repeatedly invalidated by ILM transitions ({retries} retries exceeded)"
                )
            time.sleep(0.1) # brief pause before opening fresh PIT
        finally:
            if pit_id:
                try:
                    client.close_pit(pit_id)
                except Exception:
                    pass

    return []
