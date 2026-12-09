"""
Unit tests for Elasticsearch 9.5 PIT Client and recovery mechanisms.
"""

import unittest
from integrity_verifier.engine.es_client import (
    MockElasticsearchCluster, ElasticsearchAccessException,
    PITInvalidatedException, fetch_window_events_robust
)


class TestElasticsearchClient(unittest.TestCase):

    def setUp(self):
        self.cluster = MockElasticsearchCluster()
        # Seed test documents
        for i in range(25):
            self.cluster.add_document({
                "@timestamp": "2026-09-22T10:01:00Z",
                "integrity": {
                    "source": "syslog:0",
                    "seq": 100 + i,
                    "ingested": "2026-09-22T10:01:00Z"
                },
                "event": {"original": f"log message {i}"}
            })

    def test_pit_search_after_pagination(self):
        # Fetch with batch size 10 -> will require 3 pages (10, 10, 5)
        events = fetch_window_events_robust(
            client=self.cluster,
            target="syslog",
            source_filter="syslog:0",
            first_offset=100,
            last_offset=124,
            batch_size=10
        )
        self.assertEqual(len(events), 25)
        self.assertEqual(events[0]["integrity"]["seq"], 100)
        self.assertEqual(events[-1]["integrity"]["seq"], 124)

    def test_pit_invalidation_recovery(self):
        # Inject simulated ILM snapshot mount invalidation on 2nd search call
        self.cluster.simulate_pit_invalidation_on_call = 2

        # Client must catch PITInvalidatedException, open a fresh PIT, and succeed!
        events = fetch_window_events_robust(
            client=self.cluster,
            target="syslog",
            source_filter="syslog:0",
            first_offset=100,
            last_offset=124,
            batch_size=10,
            max_retries=3
        )
        self.assertEqual(len(events), 25)

    def test_shard_failure_raises_access_exception(self):
        # Simulate unreachable node / repository with allow_partial_search_results=false
        self.cluster.simulate_shard_failure = True

        with self.assertRaises(ElasticsearchAccessException):
            fetch_window_events_robust(
                client=self.cluster,
                target="syslog",
                source_filter="syslog:0",
                first_offset=100,
                last_offset=124
            )

    def test_out_of_scope_events_count(self):
        # Add 3 documents that bypassed collection layer (no integrity fields)
        for i in range(3):
            self.cluster.add_document({
                "@timestamp": "2026-09-22T10:02:00Z",
                "message": f"direct agent ingest without integrity {i}"
            })

        count = self.cluster.count_out_of_scope_events(
            "syslog",
            "2026-09-22T10:00:00Z",
            "2026-09-22T10:05:00Z"
        )
        self.assertEqual(count, 3)


if __name__ == "__main__":
    unittest.main()
