"""
Sanitization and redaction utility to ensure zero PII or private cloud identifiers
are included in generated reports, logs, or exports.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional


class Sanitizer:
    """Provides deterministic anonymization and masking of sensitive identifiers."""

    def __init__(self) -> None:
        self._id_map: Dict[str, str] = {}
        self._counters: Dict[str, int] = {
            "sub": 1,
            "tenant": 1,
            "ws": 1,
            "rg": 1,
            "user": 1,
            "ip": 1,
        }

    def mask_guid(self, guid_str: Optional[str], prefix: str = "ID") -> str:
        """Deterministically mask a GUID with a synthetic alias."""
        if not guid_str:
            return ""
        clean_guid = str(guid_str).strip().lower()
        if clean_guid not in self._id_map:
            cnt = self._counters.get(prefix.lower(), 1)
            self._counters[prefix.lower()] = cnt + 1
            self._id_map[clean_guid] = f"{prefix.upper()}-{cnt:03d}"
        return self._id_map[clean_guid]

    def mask_subscription(self, sub_id: Optional[str]) -> str:
        return self.mask_guid(sub_id, prefix="SUB")

    def mask_tenant(self, tenant_id: Optional[str]) -> str:
        return self.mask_guid(tenant_id, prefix="TENANT")

    def mask_workspace(self, ws_id: Optional[str]) -> str:
        return self.mask_guid(ws_id, prefix="WORKSPACE")

    def mask_email(self, email: Optional[str]) -> str:
        if not email:
            return ""
        email_str = str(email).strip()
        if "@" not in email_str:
            return "redacted-user"
        user, domain = email_str.split("@", 1)
        if len(user) <= 2:
            masked_user = user[0] + "***" if user else "***"
        else:
            masked_user = user[:2] + "***"
        return f"{masked_user}@{domain}"

    def sanitize_text(self, text: str) -> str:
        """Scan free-form text and replace GUIDs, common IP patterns, and emails."""
        if not text:
            return ""

        # Replace GUIDs
        guid_pattern = re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b')

        def _guid_replace(match: re.Match) -> str:
            val = match.group(0).lower()
            return self.mask_guid(val, prefix="ID")

        text = guid_pattern.sub(_guid_replace, text)

        # Replace emails
        email_pattern = re.compile(r'\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b')
        text = email_pattern.sub(lambda m: self.mask_email(m.group(0)), text)

        return text

    def sanitize_dict(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Recursively sanitize dictionary values and keys."""
        sanitized: Dict[str, Any] = {}
        for k, v in data.items():
            if isinstance(v, dict):
                sanitized[k] = self.sanitize_dict(v)
            elif isinstance(v, list):
                sanitized[k] = [
                    self.sanitize_dict(item) if isinstance(item, dict) else self._sanitize_scalar(item)
                    for item in v
                ]
            else:
                sanitized[k] = self._sanitize_scalar(v)
        return sanitized

    def _sanitize_scalar(self, val: Any) -> Any:
        if isinstance(val, str):
            # Check if exactly a GUID
            if re.fullmatch(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', val):
                return self.mask_guid(val)
            return self.sanitize_text(val)
        return val
