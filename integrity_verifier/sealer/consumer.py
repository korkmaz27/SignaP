"""
Kafka Ingest Consumer Adapter.
Consumes records from Kafka topics using LogAppendTime timestamps.
Provides abstract interface and in-memory replay consumer for deterministic testing.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from typing import List, Optional, Dict, Any


@dataclass
class KafkaRecord:
    topic: str
    partition: int
    offset: int
    timestamp_ms: int           # Broker LogAppendTime (milliseconds since epoch)
    value: bytes
    headers: Dict[str, bytes] = field(default_factory=dict)

    @property
    def timestamp_seconds(self) -> float:
        return self.timestamp_ms / 1000.0

    @property
    def timestamp_iso(self) -> str:
        dt = datetime.fromtimestamp(self.timestamp_seconds, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    def value_as_json(self) -> Optional[Dict[str, Any]]:
        try:
            return json.loads(self.value.decode("utf-8"))
        except Exception:
            return None


class IKafkaConsumer(ABC):
    """Abstract interface for Kafka consumer."""

    @abstractmethod
    def poll(self, max_records: int = 100) -> List[KafkaRecord]:
        pass

    @abstractmethod
    def close(self) -> None:
        pass


class ReplayKafkaConsumer(IKafkaConsumer):
    """
    Deterministic in-memory replay consumer for testing, batch processing, and offline simulations.
    """

    def __init__(self, records: Optional[List[KafkaRecord]] = None):
        self._records: List[KafkaRecord] = sorted(
            records or [],
            key=lambda r: (r.topic, r.partition, r.offset)
        )
        self._cursor = 0

    def add_record(self, record: KafkaRecord) -> None:
        self._records.append(record)
        self._records.sort(key=lambda r: (r.topic, r.partition, r.offset))

    def poll(self, max_records: int = 100) -> List[KafkaRecord]:
        if self._cursor >= len(self._records):
            return []
        batch = self._records[self._cursor : self._cursor + max_records]
        self._cursor += len(batch)
        return batch

    def close(self) -> None:
        pass

    def reset(self) -> None:
        self._cursor = 0

    @property
    def has_more(self) -> bool:
        return self._cursor < len(self._records)
