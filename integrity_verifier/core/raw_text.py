"""Which field of an Elasticsearch document holds the sealed text."""

import json
from typing import Any, Dict


def raw_event_text(ev: Dict[str, Any]) -> Any:
    """
    integrity.original is an untouched copy kept for streams whose ingest pipelines rewrite or drop event.original.
    If both fields exist and differ, event.original is used: otherwise adding a correct copy next to an altered
    event.original would hide the alteration.
    """
    original = (ev.get("event") or {}).get("original")
    copy = (ev.get("integrity") or {}).get("original")
    if copy is not None and (original is None or original == copy):
        return copy
    # Structured events (Elastic Defend, auditd ...) are sealed as JSON that contains message; a pipeline may copy message to
    # event.original. It is then covered by the seal as well, so any other value still counts as an alteration.
    if isinstance(copy, str) and copy.startswith("{"):
        try:
            if json.loads(copy).get("message") == original:
                return copy
        except ValueError:
            pass
    return original if original is not None else ev.get("raw_message", "")
