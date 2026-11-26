import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class Evidence:
    """
    Immutable representation of an observed fact.
    Must not depend on OS-specific or collection-specific libraries.
    """

    evidence_id: str
    source: str
    category: str
    asset: str
    component: str
    observation: str
    raw_data: Any
    confidence: float
    platform: str
    collection_method: str
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


def evidence_digest(evidence: dict[str, Any]) -> str:
    """SHA-256 over the canonical JSON of a serialized evidence, ignoring its own hash."""
    payload = {key: value for key, value in evidence.items() if key != "sha256"}
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
