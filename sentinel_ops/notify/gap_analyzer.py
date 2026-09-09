"""
Notification and detection gap analyzer.
Identifies unmonitored data sources, unactioned incidents, and missing IOC notification triggers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Set

from sentinel_ops.ioc.models import IOCType
from sentinel_ops.notify.collector import AlertRuleInfo, AutomationRuleInfo
from sentinel_ops.schema.collector import TableInfo


@dataclass
class UnmonitoredSourceGap:
    table_name: str
    domain: str
    ingestion_mb_7d: float
    description: str


@dataclass
class NotificationGapReport:
    total_alert_rules: int
    enabled_alert_rules: int
    total_automation_rules: int
    has_active_playbooks: bool
    unmonitored_sources: List[UnmonitoredSourceGap] = field(default_factory=list)
    unactioned_incidents_warning: bool = False
    missing_ti_matching_rules: List[str] = field(default_factory=list)
    high_priority_gaps: List[str] = field(default_factory=list)


class NotificationGapAnalyzer:
    """Performs deep gap analysis across data sources, alerting rules, and automation."""

    @staticmethod
    def analyze_gaps(
        tables: List[TableInfo],
        alert_rules: List[AlertRuleInfo],
        automation_rules: List[AutomationRuleInfo],
        active_ioc_types: List[IOCType],
    ) -> NotificationGapReport:
        enabled_rules = [r for r in alert_rules if r.enabled]
        total_automation = len(automation_rules)
        has_playbooks = any(a.has_playbook_action for a in automation_rules)

        # 1. Inspect queries in enabled alert rules to see which tables are referenced
        referenced_tables: Set[str] = set()
        ti_matching_rules: Set[str] = set()

        for rule in enabled_rules:
            if rule.query:
                # Find all table name tokens in KQL query
                tokens = set(re.findall(r'\b[A-Za-z0-9_]{3,}\b', rule.query))
                for t in tokens:
                    referenced_tables.add(t.lower())

                if "threatintelligenceindicator" in rule.query.lower():
                    ti_matching_rules.add(rule.display_name)

        # 2. Identify unmonitored data sources with active ingestion
        unmonitored: List[UnmonitoredSourceGap] = []
        high_priority_gaps: List[str] = []

        for tbl in tables:
            # Check if table has active ingestion
            ingest_mb = tbl.ingestion_mb_7d or 0.0
            if ingest_mb > 0.0:
                if tbl.name.lower() not in referenced_tables:
                    gap = UnmonitoredSourceGap(
                        table_name=tbl.name,
                        domain=tbl.domain,
                        ingestion_mb_7d=ingest_mb,
                        description=(
                            f"Active ingestion ({ingest_mb:.1f} MB/7d) but no enabled "
                            f"alert rule references this table."
                        ),
                    )
                    unmonitored.append(gap)
                    if tbl.domain in ("Identity", "Endpoint", "Network"):
                        high_priority_gaps.append(
                            f"Unmonitored {tbl.domain} source: '{tbl.name}' is ingesting data without any active detection rules."
                        )

        # 3. Check for unactioned incidents (rules create incidents, but no playbook notifications exist)
        incident_rules_exist = any(r.creates_incident for r in enabled_rules)
        unactioned_warning = False
        if incident_rules_exist and not has_playbooks:
            unactioned_warning = True
            high_priority_gaps.append(
                "No incident notification playbooks configured: Alert rules create incidents, "
                "but no automation rules trigger emails, Teams/Slack alerts, or ticketing."
            )

        # 4. Check for TI matching rules if IOCs exist
        missing_ti: List[str] = []
        if active_ioc_types:
            if not ti_matching_rules:
                missing_ti.append("No active Threat Intelligence analytics rules detected.")
                high_priority_gaps.append(
                    "Threat intelligence indicators are loaded in the workspace, "
                    "but zero TI correlation analytics rules are enabled."
                )

        return NotificationGapReport(
            total_alert_rules=len(alert_rules),
            enabled_alert_rules=len(enabled_rules),
            total_automation_rules=total_automation,
            has_active_playbooks=has_playbooks,
            unmonitored_sources=unmonitored,
            unactioned_incidents_warning=unactioned_warning,
            missing_ti_matching_rules=missing_ti,
            high_priority_gaps=high_priority_gaps,
        )
