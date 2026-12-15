"""
Regression tests for:
- ElasticsearchClient sending valid Query DSL for window fetches (real cluster path).
- Platform signing keypair persisting across server restarts.
"""

import os
import tempfile
import unittest

from integrity_verifier.engine.es_client import (
    ElasticsearchClient, MockElasticsearchCluster, fetch_window_events_robust, to_es_query_dsl
)
from integrity_verifier.run_server import load_or_create_platform_keypair


class TestToEsQueryDsl(unittest.TestCase):

    def test_window_query_translated(self):
        dsl = to_es_query_dsl({"source": "audit-events:0", "min_offset": 10, "max_offset": 20})
        self.assertEqual(dsl, {"bool": {"filter": [
            {"term": {"integrity.source": "audit-events:0"}},
            {"range": {"integrity.seq": {"gte": 10, "lte": 20}}},
        ]}})

    def test_zero_offsets_kept(self):
        dsl = to_es_query_dsl({"source": "s:0", "min_offset": 0, "max_offset": 0})
        self.assertIn({"range": {"integrity.seq": {"gte": 0, "lte": 0}}}, dsl["bool"]["filter"])

    def test_partial_and_empty(self):
        self.assertEqual(to_es_query_dsl({"min_offset": 5}),
                         {"bool": {"filter": [{"range": {"integrity.seq": {"gte": 5}}}]}})
        self.assertEqual(to_es_query_dsl({}), {"match_all": {}})
        self.assertEqual(to_es_query_dsl({"source": None}), {"match_all": {}})

    def test_existing_dsl_untouched(self):
        q = {"bool": {"must": [{"match_all": {}}]}}
        self.assertIs(to_es_query_dsl(q), q)


class _RecordingClient(ElasticsearchClient):
    """Real client with the HTTP layer replaced by an in-memory recorder."""

    def __init__(self, pages):
        super().__init__(endpoint_url="https://es.invalid:9200")
        self.pages = list(pages)
        self.requests = []

    def _http_request(self, method, path, body=None, timeout=None):
        self.requests.append((method, path, body))
        if path.endswith("_pit?keep_alive=5m"):
            return {"id": "pit-1"}
        if path == "_pit":
            return {}
        return {"hits": {"hits": self.pages.pop(0) if self.pages else []}}


class TestRealClientWindowFetch(unittest.TestCase):

    def test_search_body_is_valid_dsl(self):
        hit = lambda seq: {"_source": {"integrity": {"source": "s:0", "seq": seq}}, "sort": ["s:0", seq, seq]}
        client = _RecordingClient([[hit(1), hit(2)]])
        events = fetch_window_events_robust(client, "s", "s:0", 1, 2, batch_size=1000)

        self.assertEqual([e["integrity"]["seq"] for e in events], [1, 2])
        searches = [(p, b) for (m, p, b) in client.requests if p.startswith("_search")]
        self.assertEqual(len(searches), 1)
        path, body = searches[0]
        query = body["query"]
        self.assertNotIn("source", query)
        self.assertNotIn("min_offset", query)
        self.assertEqual(query["bool"]["filter"][1], {"range": {"integrity.seq": {"gte": 1, "lte": 2}}})
        # Must be a URL parameter; Elasticsearch rejects it inside the request body
        self.assertEqual(path, "_search?allow_partial_search_results=false")
        self.assertNotIn("allow_partial_search_results", body)

    def test_mock_cluster_still_accepts_internal_form(self):
        es = MockElasticsearchCluster()
        for seq in range(1, 4):
            es.add_document({"integrity": {"source": "s:0", "seq": seq}, "@timestamp": "2026-01-01T00:00:00Z"})
        events = fetch_window_events_robust(es, "s", "s:0", 2, 3)
        self.assertEqual([e["integrity"]["seq"] for e in events], [2, 3])


class TestPersistentKeypair(unittest.TestCase):

    def test_same_keys_after_restart(self):
        with tempfile.TemporaryDirectory() as d:
            keys_dir = os.path.join(d, "keys")
            first = load_or_create_platform_keypair(keys_dir)
            second = load_or_create_platform_keypair(keys_dir)
            self.assertEqual(first, second)
            self.assertIn("PRIVATE KEY", first[0])
            self.assertEqual(os.stat(os.path.join(keys_dir, "platform_private.pem")).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(keys_dir).st_mode & 0o777, 0o700)

    def test_empty_files_regenerated(self):
        with tempfile.TemporaryDirectory() as d:
            keys_dir = os.path.join(d, "keys")
            os.makedirs(keys_dir)
            for n in ("platform_private.pem", "platform_public.pem"):
                open(os.path.join(keys_dir, n), "w").close()
            priv, pub = load_or_create_platform_keypair(keys_dir)
            self.assertIn("PRIVATE KEY", priv)
            self.assertIn("PUBLIC KEY", pub)


if __name__ == "__main__":
    unittest.main()
