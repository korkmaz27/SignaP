"""
Sealer Configuration and Dynamic Parameter Versioning.
Enforces configuration immutability within an epoch:
Parameter changes only activate upon the start of the subsequent epoch.
"""

from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any
from integrity_verifier.core.crypto import DEFAULT_HASH_ALGO, DEFAULT_SIG_ALGO


@dataclass
class SealerConfig:
    group_max_events: int = 10000               # Default 10,000 events per group
    group_max_duration_seconds: float = 60.0     # Default 60 seconds duration limit
    window_duration_seconds: float = 300.0       # Default 5 minutes per window (partition-scoped)
    epoch_duration_seconds: float = 3600.0       # Default 1 hour per epoch (cross-partition)

    dataset_mode: str = "raw"                    # "raw" (event.original) or "fields"
    field_list: List[str] = field(default_factory=list)

    hash_algo: str = DEFAULT_HASH_ALGO
    signature_algo: str = DEFAULT_SIG_ALGO
    key_id: str = "platform-key-primary"
    param_version: int = 1

    s3_queue_max_length: int = 5000
    s3_queue_max_age_seconds: float = 3600.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "SealerConfig":
        return cls(**d)


class VersionedConfigManager:
    """
    Manages sealer configuration versions.
    Per requirements, configuration updates take effect only at the start of the next epoch.
    """

    def __init__(self, initial_config: SealerConfig):
        self.active_config = initial_config
        self.pending_config: SealerConfig = None

    def stage_config_update(self, new_config: SealerConfig) -> None:
        """Stages new configuration to be applied on next epoch boundary."""
        new_config.param_version = self.active_config.param_version + 1
        self.pending_config = new_config

    def apply_pending_config_if_any(self) -> SealerConfig:
        """Activates pending configuration upon epoch transition."""
        if self.pending_config is not None:
            self.active_config = self.pending_config
            self.pending_config = None
        return self.active_config
