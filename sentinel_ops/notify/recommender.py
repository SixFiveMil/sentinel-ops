"""
Recommends notification automation rules, playbooks, and detection templates
to close security operations blindspots.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from sentinel_ops.notify.gap_analyzer import NotificationGapReport

RECOMMENDED_PLAYBOOKS = [
    {
        "name": "Send-Incident-Email-Notification",
        "type": "Logic App Playbook",
        "description": "Sends formatted email notification to SOC distribution list on High/Medium incident creation.",
        "trigger": "Microsoft Sentinel Incident Creation",
    },
    {
        "name": "Post-Incident-Teams-Webhook",
        "type": "Logic App Playbook",
        "description": "Posts incident alert card with triage buttons to Microsoft Teams or Slack SOC channel.",
        "trigger": "Microsoft Sentinel Incident Creation",
    },
    {
        "name": "Create-ITSM-ServiceNow-Incident",
        "type": "Logic App Playbook",
        "description": "Automatically opens a ticket in ServiceNow / Jira when a confirmed security incident triggers.",
        "trigger": "Microsoft Sentinel Incident Creation",
    },
]

RECOMMENDED_TI_TEMPLATES = [
    {
        "template_name": "TI map IP entity to CommonSecurityLog",
        "ioc_type": "ipv4-addr",
        "target_table": "CommonSecurityLog",
        "description": "Correlates high-confidence IP IOCs with inbound/outbound firewall & proxy logs.",
    },
    {
        "template_name": "TI map Domain entity to DnsEvents",
        "ioc_type": "domain-name",
        "target_table": "DnsEvents",
        "description": "Alerts when internal clients query domains flagged by threat intelligence.",
    },
    {
        "template_name": "TI map File Hash to DeviceFileEvents",
        "ioc_type": "file-sha256",
        "target_table": "DeviceFileEvents",
        "description": "Alerts on endpoint file creation matching known malicious SHA256 hashes.",
    },
    {
        "template_name": "TI map IP entity to SigninLogs",
        "ioc_type": "ipv4-addr",
        "target_table": "SigninLogs",
        "description": "Detects user authentication attempts originating from threat intelligence IPs.",
    },
]


@dataclass
class RecommendationItem:
    category: str  # Notification, TI Correlation, Source Coverage
    title: str
    action_type: str
    rationale: str


class NotificationRecommender:
    """Generates actionable recommendations based on gap analysis."""

    @staticmethod
    def recommend(gap_report: NotificationGapReport) -> List[RecommendationItem]:
        recommendations: List[RecommendationItem] = []

        # 1. Playbook recommendations if unactioned
        if gap_report.unactioned_incidents_warning:
            for pb in RECOMMENDED_PLAYBOOKS:
                recommendations.append(RecommendationItem(
                    category="Incident Notification",
                    title=f"Deploy '{pb['name']}'",
                    action_type=pb["type"],
                    rationale=f"{pb['description']} Triggered on {pb['trigger']}.",
                ))

        # 2. TI rule recommendations
        if gap_report.missing_ti_matching_rules:
            for ti_tpl in RECOMMENDED_TI_TEMPLATES:
                recommendations.append(RecommendationItem(
                    category="Threat Intelligence Detection",
                    title=f"Enable Content Hub Rule: '{ti_tpl['template_name']}'",
                    action_type="Analytics Rule",
                    rationale=f"{ti_tpl['description']} (Targets {ti_tpl['target_table']}).",
                ))

        # 3. Recommendations for unmonitored tables
        for gap in gap_report.unmonitored_sources:
            recommendations.append(RecommendationItem(
                category="Data Source Coverage",
                title=f"Configure Analytics Rules for '{gap.table_name}'",
                action_type="Analytics Rule",
                rationale=(
                    f"Table is actively ingesting {gap.ingestion_mb_7d:.1f} MB/7d in domain '{gap.domain}' "
                    f"with no active detection rules."
                ),
            ))

        return recommendations
