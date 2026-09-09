"""
Workspace schema and data source collector.
Safely extracts table schemas and ingestion metadata WITHOUT dumping sample rows or PII.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from sentinel_ops.core.client import LogsQueryWrapper, RestClient
from sentinel_ops.schema.connector_catalog import get_connectors_for_table, identify_domain

logger = logging.getLogger(__name__)

KUSTO_TYPE_MAP = {
    "string": "string",
    "char": "string",
    "int": "integer",
    "int16": "integer",
    "int32": "integer",
    "int64": "integer",
    "long": "integer",
    "short": "integer",
    "uint16": "integer",
    "uint32": "integer",
    "uint64": "integer",
    "byte": "integer",
    "sbyte": "integer",
    "real": "number",
    "double": "number",
    "decimal": "number",
    "single": "number",
    "float": "number",
    "bool": "boolean",
    "boolean": "boolean",
    "datetime": "datetime",
    "date": "date",
    "timespan": "duration",
    "guid": "guid",
    "object": "dynamic",
    "dynamic": "dynamic",
    "bytes": "bytes",
    "byte[]": "bytes",
}


@dataclass
class ColumnSchema:
    name: str
    data_type: str
    normalized_type: str


@dataclass
class TableInfo:
    name: str
    domain: str
    connectors: List[str]
    column_count: int
    columns: List[ColumnSchema]
    ingestion_mb_7d: Optional[float] = None
    last_ingested: Optional[str] = None
    has_time_generated: bool = False


@dataclass
class WorkspaceSchemaReport:
    workspace_id: str
    workspace_name: Optional[str]
    resource_group: Optional[str]
    subscription_id: Optional[str]
    total_tables: int
    tables: List[TableInfo] = field(default_factory=list)
    domain_breakdown: Dict[str, int] = field(default_factory=dict)


def normalize_kusto_type(raw_type: Optional[str]) -> str:
    """Normalize raw KQL type strings into standard cross-platform data types."""
    if not raw_type:
        return "unknown"
    clean = str(raw_type).strip().lower()
    if clean.startswith("system."):
        clean = clean.split("system.", 1)[1]
    return KUSTO_TYPE_MAP.get(clean, "unknown")


class SchemaCollector:
    """Discovers workspaces, active tables, and schemas in a privacy-preserving manner."""

    def __init__(self, logs_wrapper: LogsQueryWrapper, rest_client: Optional[RestClient] = None) -> None:
        self.logs_wrapper = logs_wrapper
        self.rest_client = rest_client

    def discover_workspaces(self, subscription_id: str, credential: Any) -> List[Dict[str, str]]:
        """List Log Analytics workspaces in a subscription via ARM client."""
        try:
            from azure.mgmt.loganalytics import LogAnalyticsManagementClient

            client = LogAnalyticsManagementClient(credential, subscription_id)
            workspaces = []
            for w in client.workspaces.list():
                workspaces.append({
                    "name": w.name,
                    "customer_id": w.customer_id,
                    "resource_id": w.id,
                    "location": w.location,
                })
            return workspaces
        except Exception as e:
            logger.warning("Could not list workspaces via ARM API: %s", e)
            return []

    def get_active_tables(self, workspace_id: str) -> Dict[str, Dict[str, Any]]:
        """
        Discover active tables and their 7-day ingestion volume via the Usage table.
        Falls back to search * if Usage is unavailable.
        """
        table_meta: Dict[str, Dict[str, Any]] = {}

        # Primary method: Ingestion metrics from Usage table
        usage_query = (
            "Usage "
            "| where TimeGenerated > ago(7d) "
            "| summarize IngestionMB = round(sum(Quantity), 2), LastIngested = max(TimeGenerated) by DataType "
            "| order by IngestionMB desc"
        )
        try:
            logger.info("Querying table ingestion activity from Usage table...")
            rows = self.logs_wrapper.query(workspace_id, usage_query, operation="Usage table scan")
            for r in rows:
                tname = str(r.get("DataType", "")).strip()
                if tname:
                    table_meta[tname] = {
                        "ingestion_mb_7d": float(r.get("IngestionMB", 0.0)),
                        "last_ingested": str(r.get("LastIngested", "")),
                    }
        except Exception as e:
            logger.debug("Usage table query failed or is empty: %s", e)

        # Fallback if Usage query returned nothing
        if not table_meta:
            logger.info("Falling back to search * table discovery...")
            fallback_query = (
                "search * "
                "| summarize Count=count() by $table "
                "| project Table=$table, Count "
                "| order by Table asc"
            )
            try:
                rows = self.logs_wrapper.query(workspace_id, fallback_query, operation="Fallback table search")
                for r in rows:
                    tname = str(r.get("Table", "")).strip()
                    if tname:
                        table_meta[tname] = {"ingestion_mb_7d": None, "last_ingested": None}
            except Exception as e:
                logger.error("Fallback table discovery query failed: %s", e)

        return table_meta

    def get_table_schema(self, workspace_id: str, table_name: str) -> List[ColumnSchema]:
        """
        Safely retrieve table schema via KQL getschema.
        Zero raw rows or user data are pulled or stored.
        """
        query = f"{table_name} | getschema"
        columns: List[ColumnSchema] = []

        try:
            rows = self.logs_wrapper.query(workspace_id, query, operation=f"getschema for {table_name}")
            for r in rows:
                col_name = r.get("ColumnName") or r.get("name")
                data_type = r.get("DataType") or r.get("ColumnType") or r.get("type")
                if col_name:
                    norm = normalize_kusto_type(str(data_type))
                    columns.append(ColumnSchema(
                        name=str(col_name),
                        data_type=str(data_type) if data_type else "unknown",
                        normalized_type=norm,
                    ))
        except Exception as e:
            logger.warning("Failed to retrieve schema for %s: %s", table_name, e)

        return columns

    def assess_workspace(
        self,
        workspace_id: str,
        workspace_name: Optional[str] = None,
        resource_group: Optional[str] = None,
        subscription_id: Optional[str] = None,
    ) -> WorkspaceSchemaReport:
        """Run full schema and data connector assessment for a workspace."""
        active_tables = self.get_active_tables(workspace_id)
        report = WorkspaceSchemaReport(
            workspace_id=workspace_id,
            workspace_name=workspace_name,
            resource_group=resource_group,
            subscription_id=subscription_id,
            total_tables=len(active_tables),
        )

        domain_counts: Dict[str, int] = {}
        for tname, meta in active_tables.items():
            cols = self.get_table_schema(workspace_id, tname)
            connectors = [c.display_name for c in get_connectors_for_table(tname)]
            domain = identify_domain(tname)
            domain_counts[domain] = domain_counts.get(domain, 0) + 1

            has_time_gen = any(c.name.lower() == "timegenerated" for c in cols)

            report.tables.append(TableInfo(
                name=tname,
                domain=domain,
                connectors=connectors,
                column_count=len(cols),
                columns=cols,
                ingestion_mb_7d=meta.get("ingestion_mb_7d"),
                last_ingested=meta.get("last_ingested"),
                has_time_generated=has_time_gen,
            ))

        report.domain_breakdown = domain_counts
        return report
