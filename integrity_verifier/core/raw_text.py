"""Which field of an Elasticsearch document holds the sealed text."""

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
    return original if original is not None else ev.get("raw_message", "")
