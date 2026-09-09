"""
Collector for Microsoft Sentinel Alert Rules, Automation Rules, and Incident Triggers.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from sentinel_ops.core.client import LogsQueryWrapper, RestClient

logger = logging.getLogger(__name__)

SENTINEL_API_VERSION = "2023-11-01"


@dataclass
class AlertRuleInfo:
    rule_id: str
    display_name: str
    rule_type: str  # Scheduled, NRT, Fusion, MicrosoftSecurityIncidentCreation, ML
    enabled: bool
    severity: str  # High, Medium, Low, Informational
    tactics: List[str] = field(default_factory=list)
    query: Optional[str] = None
    creates_incident: bool = True
    template_id: Optional[str] = None


@dataclass
class AutomationRuleInfo:
    rule_id: str
    display_name: str
    order: int
    triggering_logic: str  # IncidentCreated, IncidentUpdated, AlertCreated
    actions: List[Dict[str, Any]] = field(default_factory=list)
    has_playbook_action: bool = False


class NotificationCollector:
    """Collects alerting rules and notification automation rules from Microsoft Sentinel."""

    def __init__(self, rest_client: RestClient, logs_wrapper: Optional[LogsQueryWrapper] = None) -> None:
        self.rest_client = rest_client
        self.logs_wrapper = logs_wrapper

    def get_alert_rules(
        self,
        subscription_id: str,
        resource_group: str,
        workspace_name: str,
    ) -> List[AlertRuleInfo]:
        """Fetch all deployed analytics rules in the workspace."""
        url = (
            f"https://management.azure.com/subscriptions/{subscription_id}"
            f"/resourceGroups/{resource_group}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{workspace_name}"
            f"/providers/Microsoft.SecurityInsights/alertRules?api-version={SENTINEL_API_VERSION}"
        )

        rules: List[AlertRuleInfo] = []
        try:
            logger.info("Fetching Sentinel alert rules...")
            items = self.rest_client.fetch_paginated(url, operation="Fetch Alert Rules")
            for item in items:
                props = item.get("properties", {})
                kind = item.get("kind", "Scheduled")
                enabled = props.get("enabled", True)
                sev = props.get("severity", "Medium")
                tactics = props.get("tactics", [])
                query = props.get("query")
                inc_config = props.get("incidentConfiguration", {})
                creates_inc = inc_config.get("createIncident", True)
                template_id = props.get("alertRuleTemplateName")

                rules.append(AlertRuleInfo(
                    rule_id=item.get("name", ""),
                    display_name=props.get("displayName", item.get("name", "Unknown Rule")),
                    rule_type=kind,
                    enabled=enabled,
                    severity=sev,
                    tactics=tactics,
                    query=query,
                    creates_incident=creates_inc,
                    template_id=template_id,
                ))
        except Exception as e:
            logger.warning("Could not fetch alert rules via REST API: %s", e)

        return rules

    def get_automation_rules(
        self,
        subscription_id: str,
        resource_group: str,
        workspace_name: str,
    ) -> List[AutomationRuleInfo]:
        """Fetch automation rules and playbook notification actions."""
        url = (
            f"https://management.azure.com/subscriptions/{subscription_id}"
            f"/resourceGroups/{resource_group}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{workspace_name}"
            f"/providers/Microsoft.SecurityInsights/automationRules?api-version={SENTINEL_API_VERSION}"
        )

        rules: List[AutomationRuleInfo] = []
        try:
            logger.info("Fetching Sentinel automation rules...")
            items = self.rest_client.fetch_paginated(url, operation="Fetch Automation Rules")
            for item in items:
                props = item.get("properties", {})
                actions = props.get("actions", [])
                has_playbook = any(
                    a.get("actionType") == "RunPlaybook" or "logicapp" in str(a).lower()
                    for a in actions
                )

                rules.append(AutomationRuleInfo(
                    rule_id=item.get("name", ""),
                    display_name=props.get("displayName", item.get("name", "Unknown Automation")),
                    order=props.get("order", 0),
                    triggering_logic=str(props.get("triggeringLogic", {}).get("triggingLogic", "IncidentCreated")),
                    actions=actions,
                    has_playbook_action=has_playbook,
                ))
        except Exception as e:
            logger.warning("Could not fetch automation rules via REST API: %s", e)

        return rules
