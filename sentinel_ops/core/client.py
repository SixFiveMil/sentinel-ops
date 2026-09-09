"""
Resilient client for Azure Resource Manager REST APIs and Azure Monitor Logs queries.
Features automatic exponential backoff, jitter, and rate-limit handling.
"""

from __future__ import annotations

import json
import logging
import random
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class RestClient:
    """Resilient REST client for Azure Management and GitHub APIs."""

    def __init__(
        self,
        token_getter: Optional[Any] = None,
        max_retries: int = 4,
        base_delay: float = 1.0,
        max_delay: float = 30.0,
    ) -> None:
        self.token_getter = token_getter
        self.max_retries = max_retries
        self.base_delay = base_delay
        self.max_delay = max_delay

    def _sleep_with_backoff(self, attempt: int) -> None:
        delay = min(self.max_delay, self.base_delay * (2 ** attempt))
        jitter = random.uniform(0, delay * 0.25)
        time.sleep(delay + jitter)

    def get_json(
        self,
        url: str,
        token: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        operation: str = "API request",
    ) -> Dict[str, Any]:
        """Perform a GET request with retries and return parsed JSON."""
        auth_token = token
        if not auth_token and self.token_getter:
            auth_token = self.token_getter()

        req_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if auth_token:
            req_headers["Authorization"] = f"Bearer {auth_token}"
        if headers:
            req_headers.update(headers)

        last_error: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                req = urllib.request.Request(url, headers=req_headers)
                with urllib.request.urlopen(req, timeout=60) as resp:
                    payload = resp.read().decode("utf-8")
                    return json.loads(payload)
            except urllib.error.HTTPError as e:
                detail = ""
                try:
                    detail = e.read().decode("utf-8")
                except Exception:
                    pass
                last_error = Exception(f"HTTP {e.code} during {operation}: {detail or e.reason}")
                # Retry on rate limiting (429) or transient server errors (500, 502, 503, 504)
                if e.code not in {429, 500, 502, 503, 504}:
                    break
            except Exception as e:
                last_error = e

            if attempt < self.max_retries:
                logger.warning("Retrying %s (attempt %d/%d)...", operation, attempt + 1, self.max_retries)
                self._sleep_with_backoff(attempt)

        raise last_error or RuntimeError(f"Failed to execute {operation}")

    def fetch_paginated(
        self,
        url: str,
        token: Optional[str] = None,
        operation: str = "paginated request",
    ) -> List[Dict[str, Any]]:
        """Fetch all pages from an Azure REST endpoint following nextLink."""
        items: List[Dict[str, Any]] = []
        next_url: Optional[str] = url

        while next_url:
            data = self.get_json(next_url, token=token, operation=operation)
            val = data.get("value", [])
            if isinstance(val, list):
                items.extend(val)
            next_url = data.get("nextLink")

        return items


class LogsQueryWrapper:
    """Wrapper around Azure Monitor LogsQueryClient with retries and result normalization."""

    def __init__(
        self,
        credential: Any,
        max_retries: int = 3,
        base_delay: float = 1.0,
        max_delay: float = 20.0,
    ) -> None:
        self.credential = credential
        self.max_retries = max_retries
        self.base_delay = base_delay
        self.max_delay = max_delay
        self._client: Optional[Any] = None

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            from azure.monitor.query import LogsQueryClient
            self._client = LogsQueryClient(self.credential)
            return self._client
        except ImportError as exc:
            raise RuntimeError("Missing azure-monitor-query package. Run: pip install -r requirements.txt") from exc

    def query(
        self,
        workspace_id: str,
        query: str,
        timespan: Optional[Any] = None,
        operation: str = "Logs query",
    ) -> List[Dict[str, Any]]:
        """Executes a Kusto query and returns rows as a list of dictionaries."""
        client = self._get_client()
        last_error: Optional[Exception] = None

        for attempt in range(self.max_retries + 1):
            try:
                resp = client.query_workspace(workspace_id, query, timespan=timespan)
                if not resp.tables:
                    return []
                table = resp.tables[0]
                cols = [c.name if hasattr(c, "name") else str(c) for c in table.columns]
                rows = []
                for r in table.rows:
                    rows.append({cols[i]: r[i] for i in range(len(cols))})
                return rows
            except Exception as e:
                last_error = e
                if attempt < self.max_retries:
                    logger.warning("Retrying %s (attempt %d/%d): %s", operation, attempt + 1, self.max_retries, e)
                    delay = min(self.max_delay, self.base_delay * (2 ** attempt))
                    time.sleep(delay)

        raise last_error or RuntimeError(f"Query failed for {operation}")
