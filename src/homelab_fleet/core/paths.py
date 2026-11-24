"""Cross-platform per-user data directory paths resolved via platformdirs."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from platformdirs import user_data_dir

DATA_DIR_ENV = "HOMELAB_FLEET_DATA_DIR"


@dataclass(frozen=True)
class DataPaths:
    """Resolved runtime storage paths under one root directory."""

    root: Path

    @classmethod
    def default(cls) -> DataPaths:
        override = os.environ.get(DATA_DIR_ENV)
        base = Path(override).expanduser() if override else Path(user_data_dir("homelab-fleet", appauthor=False))
        return cls(root=base.resolve())

    @property
    def database(self) -> Path:
        return self.root / "fleet.sqlite"

    @property
    def metrics_database(self) -> Path:
        return self.root / "metrics.sqlite"

    @property
    def bundles_dir(self) -> Path:
        return self.root / "bundles"

    def ensure(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root.chmod(0o700)
        self.bundles_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.bundles_dir.chmod(0o700)
