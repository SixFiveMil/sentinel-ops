"""Unit tests for Threat Intelligence IOC models, analysis, and hunting query generation."""

import unittest
from sentinel_ops.ioc.analyzer import IOCAnalyzer
from sentinel_ops.ioc.collector import IOCCollector, parse_ioc_type
from sentinel_ops.ioc.hunter import IOCHunter
from sentinel_ops.ioc.models import IOCType


class MockLogsWrapper:
    def __init__(self, return_data=None):
        self.return_data = return_data or []

    def query(self, workspace_id, query, timespan=None, operation=""):
        return self.return_data


class TestIOC(unittest.TestCase):
    def test_parse_ioc_type(self):
        self.assertEqual(parse_ioc_type("ipv4-addr"), IOCType.IPV4)
        self.assertEqual(parse_ioc_type("domain-name"), IOCType.DOMAIN)
        self.assertEqual(parse_ioc_type("url"), IOCType.URL)
        self.assertEqual(parse_ioc_type("file-sha256"), IOCType.FILE_HASH_SHA256)
        self.assertEqual(parse_ioc_type("file-md5"), IOCType.FILE_HASH_MD5)
        self.assertEqual(parse_ioc_type("email-addr"), IOCType.EMAIL)

    def test_ioc_analyzer(self):
        mock_summary = [{
            "Total": 100,
            "Active": 80,
            "Expired": 20,
            "HighConfidence": 30,
            "MedConfidence": 40,
            "LowConfidence": 10,
        }]
        mock_types = [
            {"Type": "ipv4-addr", "Count": 60},
            {"Type": "domain-name", "Count": 40},
        ]
        
        collector = IOCCollector(logs_wrapper=MockLogsWrapper(mock_summary))
        # Monkeypatch specific methods for test
        collector.get_indicators_by_type = lambda ws: {"ipv4-addr": 60, "domain-name": 40}
        collector.get_threat_types = lambda ws: {"malware": 50, "c2": 30}

        analyzer = IOCAnalyzer(collector=collector)
        posture = analyzer.analyze("test-ws")

        self.assertEqual(posture.total_indicators, 100)
        self.assertEqual(posture.active_indicators, 80)
        self.assertEqual(posture.high_confidence_count, 30)
        self.assertEqual(posture.by_type["ipv4-addr"], 60)

    def test_hunting_query_generation_present_tables(self):
        # Scenario: Workspace has CommonSecurityLog and DnsEvents, but NOT DeviceFileEvents
        existing_tables = ["CommonSecurityLog", "DnsEvents", "SigninLogs"]
        active_ioc_types = [IOCType.IPV4, IOCType.DOMAIN, IOCType.FILE_HASH_SHA256]

        plan = IOCHunter.generate_hunting_plan(
            existing_tables=existing_tables,
            active_ioc_types=active_ioc_types,
            lookback_days=14,
        )

        # Should find matches for IP in CommonSecurityLog and SigninLogs, and Domain in DnsEvents and CommonSecurityLog
        matched_tables = {item.table for item in plan.matched_search_targets}
        self.assertIn("CommonSecurityLog", matched_tables)
        self.assertIn("DnsEvents", matched_tables)
        self.assertIn("SigninLogs", matched_tables)

        # FileHash target (DeviceFileEvents) should be in unsupported targets because it is not ingesting
        unsupported_tables = {item.table for item in plan.unsupported_targets}
        self.assertIn("DeviceFileEvents", unsupported_tables)

        # Verify generated KQL content
        csl_ip_item = next(
            i for i in plan.matched_search_targets if i.table == "CommonSecurityLog" and i.target_column == "DestinationIP"
        )
        self.assertIn("let lookback = 14d;", csl_ip_item.kql_query)
        self.assertIn("ThreatIntelligenceIndicator", csl_ip_item.kql_query)
        self.assertIn("CommonSecurityLog", csl_ip_item.kql_query)


if __name__ == "__main__":
    unittest.main()
