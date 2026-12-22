"""
Platform Audit Logger Module.
Records all verification executions, cancellations, and authorized alterations
with username, timestamp, scope, result, and downloaded output artifacts.
"""

from datetime import datetime, timezone
import json
import os
import tempfile
from typing import Dict, Any, List, Optional


class AuditLogger:
    def __init__(self, log_dir: str):
        self.log_dir = os.path.abspath(log_dir)
        os.makedirs(self.log_dir, exist_ok=True)
        self.log_file = os.path.join(self.log_dir, "audit_log.jsonl")

    def _append_entry(self, entry: Dict[str, Any]) -> None:
        """Atomically appends an audit log entry."""
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())

    def log_verification_completed(
        self,
        username: str,
        source: str,
        partition: int,
        requested_range: Dict[str, str],
        actual_range: Dict[str, str],
        result_status: str,
        artifacts: List[str]
    ) -> Dict[str, Any]:
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event_type": "VERIFICATION_COMPLETED",
            "username": username,
            "source": source,
            "partition": partition,
            "scope": {
                "requested_range": requested_range,
                "actual_range": actual_range
            },
            "result_status": result_status,
            "downloaded_artifacts": artifacts
        }
        self._append_entry(entry)
        return entry

    def log_verification_cancelled(
        self,
        username: str,
        source: str,
        partition: int,
        requested_range: Dict[str, str],
        reason: str = "User cancelled verification task"
    ) -> Dict[str, Any]:
        """
        Cancelled tasks produce NO PDF or ZIP evidence pack.
        Only recorded in audit log.
        """
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event_type": "VERIFICATION_CANCELLED",
            "username": username,
            "source": source,
            "partition": partition,
            "scope": {
                "requested_range": requested_range
            },
            "result_status": "CANCELLED",
            "cancellation_reason": reason,
            "downloaded_artifacts": []
        }
        self._append_entry(entry)
        return entry

    def log_authorized_alteration(
        self,
        username: str,
        alteration_id: str,
        alteration_type: str,
        group_id: str,
        affected_event_count: int,
        justification: str
    ) -> Dict[str, Any]:
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event_type": "AUTHORIZED_ALTERATION_RECORDED",
            "username": username,
            "alteration_id": alteration_id,
            "alteration_type": alteration_type,
            "group_id": group_id,
            "affected_event_count": affected_event_count,
            "justification": justification
        }
        self._append_entry(entry)
        return entry

    def log_listener_token(self, event_type: str, username: str, integration_id: str,
                           name: Optional[str], result: str) -> Dict[str, Any]:
        """Who viewed or renewed a Logstash listener token (never the token itself)."""
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event_type": event_type,
            "username": username,
            "integration_id": integration_id,
            "integration_name": name or integration_id,
            "result_status": result
        }
        self._append_entry(entry)
        return entry

    def list_entries(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.log_file):
            return []
        entries = []
        with open(self.log_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
        return entries
