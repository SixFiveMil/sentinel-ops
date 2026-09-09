"""
Azure authentication manager supporting multiple credential types in priority order:
1. Service Principal (ClientSecretCredential) if environment variables are set
2. Azure CLI (AzureCliCredential)
3. Interactive Browser (InteractiveBrowserCredential)
4. DefaultAzureCredential
"""

from __future__ import annotations

import logging
import os
from typing import Any, Optional

logger = logging.getLogger(__name__)

AZURE_SDK_INSTALL_HINT = (
    "Azure SDK packages are required for live cloud operations.\n"
    "Please install them via: pip install -r requirements.txt"
)


class AuthManager:
    """Manages Azure authentication credentials and token retrieval."""

    def __init__(
        self,
        tenant_id: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
    ) -> None:
        self.tenant_id = tenant_id or os.getenv("AZURE_TENANT_ID")
        self.client_id = client_id or os.getenv("AZURE_CLIENT_ID")
        self.client_secret = client_secret or os.getenv("AZURE_CLIENT_SECRET")
        self._credential: Optional[Any] = None

    def get_credential(self) -> Any:
        """Obtains an authenticated Azure credential."""
        if self._credential is not None:
            return self._credential

        try:
            from azure.identity import (
                AzureCliCredential,
                ClientSecretCredential,
                DefaultAzureCredential,
                InteractiveBrowserCredential,
            )
        except ImportError as exc:
            raise RuntimeError(AZURE_SDK_INSTALL_HINT) from exc

        # 1. Service Principal if explicitly configured
        if self.client_id and self.client_secret and self.tenant_id:
            try:
                logger.info("Authenticating via Service Principal credentials...")
                cred = ClientSecretCredential(
                    tenant_id=self.tenant_id,
                    client_id=self.client_id,
                    client_secret=self.client_secret,
                )
                # Test credential
                cred.get_token("https://management.azure.com/.default")
                self._credential = cred
                return self._credential
            except Exception as e:
                logger.warning("Service Principal authentication failed: %s", e)

        # 2. Azure CLI
        try:
            logger.info("Attempting authentication via Azure CLI...")
            cred = AzureCliCredential()
            cred.get_token("https://management.azure.com/.default")
            self._credential = cred
            return self._credential
        except Exception as e:
            logger.debug("Azure CLI credential unavailable: %s", e)

        # 3. DefaultAzureCredential (covers Managed Identity, Environment, VS Code)
        try:
            logger.info("Attempting authentication via DefaultAzureCredential...")
            cred = DefaultAzureCredential()
            cred.get_token("https://management.azure.com/.default")
            self._credential = cred
            return self._credential
        except Exception as e:
            logger.debug("DefaultAzureCredential failed: %s", e)

        # 4. Interactive Browser login as fallback
        try:
            logger.info("Falling back to Interactive Browser login...")
            cred = InteractiveBrowserCredential()
            cred.get_token("https://management.azure.com/.default")
            self._credential = cred
            return self._credential
        except Exception as e:
            raise RuntimeError(
                f"Failed to authenticate to Azure via CLI, Service Principal, or Browser: {e}"
            ) from e

    def get_token(self, scope: str = "https://management.azure.com/.default") -> str:
        """Retrieves a bearer token for a specific scope."""
        cred = self.get_credential()
        token_obj = cred.get_token(scope)
        return token_obj.token
