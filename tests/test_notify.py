"""Unit tests for Notification & Alert Gap Analysis."""

import unittest
from sentinel_ops.ioc.models import IOCType
from sentinel_ops.notify.collector import AlertRuleInfo, AutomationRuleInfo
from sentinel_ops.notify.gap_analyzer import NotificationGapAnalyzer
from sentinel_ops.notify.recommender import NotificationRecommender
from sentinel_ops.schema.collector import TableInfo


class TestNotify(unittest.TestCase):
    def test_gap_analysis_detects_unmonitored_sources_and_missing_playbooks(self):
        # Table ingesting 500 MB with no alert rule
        tables = [
            TableInfo(
                name="CommonSecurityLog",
                domain="Network",
                connectors=["CEF"],
                column_count=40,
                columns=[],
                ingestion_mb_7d=500.0,
            ),
            TableInfo(
                name="SigninLogs",
                domain="Identity",
                connectors=["Entra ID"],
                column_count=30,
                columns=[],
                ingestion_mb_7d=200.0,
            ),
        ]

        # Rule only monitors SigninLogs
        alert_rules = [
            AlertRuleInfo(
                rule_id="r1",
                display_name="Detect Signin Anomaly",
                rule_type="Scheduled",
                enabled=True,
                severity="High",
                tactics=["InitialAccess"],
                query="SigninLogs | where ResultType == '50126'",
                creates_incident=True,
            )
        ]

        # Automation rules without playbook (no notification)
        automation_rules = [
            AutomationRuleInfo(
                rule_id="a1",
                display_name="Assign Owner",
                order=1,
                triggering_logic="IncidentCreated",
                actions=[{"actionType": "AssignOwner"}],
                has_playbook_action=False,
            )
        ]

        gap_report = NotificationGapAnalyzer.analyze_gaps(
            tables=tables,
            alert_rules=alert_rules,
            automation_rules=automation_rules,
            active_ioc_types=[IOCType.IPV4],
        )

        # CommonSecurityLog should be unmonitored
        unmonitored_names = [u.table_name for u in gap_report.unmonitored_sources]
        self.assertIn("CommonSecurityLog", unmonitored_names)
        self.assertNotIn("SigninLogs", unmonitored_names)

        # Warning for unactioned incidents should be active
        self.assertTrue(gap_report.unactioned_incidents_warning)

        # Missing TI matching rules should be flagged
        self.assertTrue(len(gap_report.missing_ti_matching_rules) > 0)

        # Recommender should generate playbooks and rules
        recommendations = NotificationRecommender.recommend(gap_report)
        categories = {r.category for r in recommendations}
        self.assertIn("Incident Notification", categories)
        self.assertIn("Threat Intelligence Detection", categories)
        self.assertIn("Data Source Coverage", categories)


if __name__ == "__main__":
    unittest.main()
