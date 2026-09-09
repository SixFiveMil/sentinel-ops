"""
Environment-agnostic configuration loader for sentinel-ops.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class SentinelConfig:
    """Holds configuration parameters for Sentinel and Azure access."""

    subscription_id: Optional[str] = None
    resource_group: Optional[str] = None
    workspace_name: Optional[str] = None
    workspace_id: Optional[str] = None  # Log Analytics Workspace Customer ID (GUID)
    tenant_id: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    github_token: Optional[str] = None
    output_dir: Path = field(default_factory=lambda: Path("output"))
    sanitize: bool = False

    @classmethod
    def from_env(cls) -> SentinelConfig:
        """Load configuration from environment variables."""
        cls._load_dotenv_if_present()

        return cls(
            subscription_id=os.getenv("AZURE_SUBSCRIPTION_ID"),
            resource_group=os.getenv("SENTINEL_RESOURCE_GROUP"),
            workspace_name=os.getenv("SENTINEL_WORKSPACE_NAME"),
            workspace_id=os.getenv("SENTINEL_WORKSPACE_ID"),
            tenant_id=os.getenv("AZURE_TENANT_ID"),
            client_id=os.getenv("AZURE_CLIENT_ID"),
            client_secret=os.getenv("AZURE_CLIENT_SECRET"),
            github_token=os.getenv("GITHUB_TOKEN"),
            output_dir=Path(os.getenv("SENTINEL_OPS_OUTPUT_DIR", "output")),
            sanitize=os.getenv("SENTINEL_OPS_SANITIZE", "false").lower() in ("true", "1", "yes"),
        )

    @staticmethod
    def _load_dotenv_if_present() -> None:
        """Simple, zero-dependency .env parser."""
        dotenv_path = Path(".env")
        if not dotenv_path.is_file():
            return

        try:
            with open(dotenv_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    k = k.strip()
                    v = v.strip().strip("'\"")
                    if k and k not in os.environ:
                        os.environ[k] = v
        except Exception:
            pass
