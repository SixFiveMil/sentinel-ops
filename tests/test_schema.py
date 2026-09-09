"""Unit tests for Schema and Data Connector assessment."""

import unittest
from sentinel_ops.schema.assessor import SchemaAssessor
from sentinel_ops.schema.collector import ColumnSchema, TableInfo, WorkspaceSchemaReport, normalize_kusto_type
from sentinel_ops.schema.connector_catalog import get_connectors_for_table, identify_domain


class TestSchema(unittest.TestCase):
    def test_normalize_kusto_type(self):
        self.assertEqual(normalize_kusto_type("System.String"), "string")
        self.assertEqual(normalize_kusto_type("int64"), "integer")
        self.assertEqual(normalize_kusto_type("datetime"), "datetime")
        self.assertEqual(normalize_kusto_type("boolean"), "boolean")
        self.assertEqual(normalize_kusto_type("dynamic"), "dynamic")
        self.assertEqual(normalize_kusto_type("unknown_custom"), "unknown")

    def test_connector_catalog(self):
        conns = get_connectors_for_table("DeviceProcessEvents")
        self.assertTrue(len(conns) > 0)
        self.assertEqual(conns[0].connector_id, "MicrosoftDefenderForEndpoint")
        self.assertEqual(conns[0].domain, "Endpoint")

    def test_domain_identification(self):
        self.assertEqual(identify_domain("SigninLogs"), "Identity")
        self.assertEqual(identify_domain("CommonSecurityLog"), "Network")
        self.assertEqual(identify_domain("DeviceFileEvents"), "Endpoint")
        self.assertEqual(identify_domain("AzureActivity"), "Cloud")
        self.assertEqual(identify_domain("CustomApp_CL"), "Custom/Other")

    def test_schema_assessor_detects_gaps(self):
        tables = [
            TableInfo(
                name="SigninLogs",
                domain="Identity",
                connectors=["Microsoft Entra ID"],
                column_count=20,
                columns=[ColumnSchema("TimeGenerated", "datetime", "datetime")],
                ingestion_mb_7d=100.0,
                has_time_generated=True,
            ),
            TableInfo(
                name="CustomDormant_CL",
                domain="Custom/Other",
                connectors=[],
                column_count=5,
                columns=[ColumnSchema("RawData", "string", "string")],
                ingestion_mb_7d=0.0,
                has_time_generated=False,
            ),
        ]
        report = WorkspaceSchemaReport(
            workspace_id="test-ws",
            workspace_name="test-ws-name",
            resource_group="test-rg",
            subscription_id="test-sub",
            total_tables=len(tables),
            tables=tables,
            domain_breakdown={"Identity": 1, "Custom/Other": 1},
        )

        health = SchemaAssessor.assess(report)
        self.assertEqual(health.active_tables_7d, 1)
        self.assertEqual(health.dormant_tables, 1)
        self.assertEqual(health.custom_log_count, 1)
        # Should flag missing Endpoint, Network, Cloud
        self.assertIn("Endpoint", health.missing_critical_domains)
        self.assertIn("Network", health.missing_critical_domains)
        self.assertIn("Cloud", health.missing_critical_domains)
        # Should flag missing TimeGenerated in CustomDormant_CL
        self.assertTrue(any("CustomDormant_CL" in f for f in health.hygiene_findings))


if __name__ == "__main__":
    unittest.main()
