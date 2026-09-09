"""
Markdown and JSON report generator for Sentinel Operationalization assessments.
Supports full PII and cloud identifier sanitization.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sentinel_ops.core.sanitization import Sanitizer
from sentinel_ops.ioc.analyzer import IOCPostureReport
from sentinel_ops.ioc.hunter import WorkspaceHuntingPlan
from sentinel_ops.notify.gap_analyzer import NotificationGapReport
from sentinel_ops.notify.recommender import RecommendationItem
from sentinel_ops.schema.assessor import SchemaHealthAssessment
from sentinel_ops.schema.collector import WorkspaceSchemaReport


class ReportGenerator:
    """Generates unified Markdown and JSON reports for Sentinel operationalization."""

    def __init__(self, sanitizer: Optional[Sanitizer] = None) -> None:
        self.sanitizer = sanitizer or Sanitizer()

    def generate_markdown(
        self,
        schema_report: WorkspaceSchemaReport,
        health: SchemaHealthAssessment,
        ioc_report: Optional[IOCPostureReport] = None,
        hunting_plan: Optional[WorkspaceHuntingPlan] = None,
        gap_report: Optional[NotificationGapReport] = None,
        recommendations: Optional[List[RecommendationItem]] = None,
        sanitize: bool = False,
    ) -> str:
        ws_id = self.sanitizer.mask_workspace(schema_report.workspace_id) if sanitize else schema_report.workspace_id
        sub_id = self.sanitizer.mask_subscription(schema_report.subscription_id) if sanitize else schema_report.subscription_id
        ws_name = schema_report.workspace_name or "Sentinel Workspace"
        rg_name = schema_report.resource_group or "Not specified"

        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        lines: List[str] = [
            f"# Microsoft Sentinel Operationalization Report",
            f"",
            f"**Generated:** {now}  ",
            f"**Workspace:** `{ws_name}` (`{ws_id}`)  ",
            f"**Resource Group:** `{rg_name}`  ",
            f"**Subscription:** `{sub_id}`  ",
            f"**Data Privacy Mode:** `{'Sanitized (Zero PII / Aliased IDs)' if sanitize else 'Standard'}`  ",
            f"",
            f"---",
            f"",
            f"## Executive Summary",
            f"",
            f"| Metric | Value |",
            f"| :--- | :--- |",
            f"| **Total Discovered Tables** | `{schema_report.total_tables}` |",
            f"| **Active Ingesting Tables (7d)** | `{health.active_tables_7d}` |",
            f"| **Dormant Tables** | `{health.dormant_tables}` |",
            f"| **Total Ingestion Volume (7d)** | `{health.total_ingestion_mb_7d:,.2f} MB` |",
            f"| **Custom Logs (`*_CL`)** | `{health.custom_log_count}` |",
        ]

        if ioc_report:
            lines.extend([
                f"| **Threat Intelligence Indicators** | `{ioc_report.total_indicators:,}` (`{ioc_report.active_indicators:,}` active) |",
                f"| **High Confidence IOCs** | `{ioc_report.high_confidence_count:,}` |",
            ])

        if gap_report:
            lines.extend([
                f"| **Active Alert Rules** | `{gap_report.enabled_alert_rules}` of `{gap_report.total_alert_rules}` |",
                f"| **Automation Rules (Playbooks)** | `{gap_report.total_automation_rules}` (`{'Active' if gap_report.has_active_playbooks else 'None'}`) |",
                f"| **Unmonitored Active Sources** | `{len(gap_report.unmonitored_sources)}` |",
            ])

        lines.extend(["", "---", "", "## 1. Schema & Data Source Assessment", ""])
        lines.append("### Security Domain Coverage")
        lines.append("| Security Domain | Active Status | Table Count |")
        lines.append("| :--- | :--- | :--- |")
        for domain, count in sorted(schema_report.domain_breakdown.items()):
            status = "✓ Present" if count > 0 else "⚠ Missing"
            lines.append(f"| **{domain}** | {status} | `{count}` |")

        if health.missing_critical_domains:
            lines.append("")
            lines.append("> [!WARNING]")
            lines.append(f"> **Visibility Gaps Detected:** The following critical security domains have no active telemetry: {', '.join(health.missing_critical_domains)}.")

        lines.append("")
        lines.append("### Table Inventory & Schema Health")
        lines.append("| Table Name | Domain | Connectors | Columns | Ingestion (7d) | TimeGenerated |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for tbl in sorted(schema_report.tables, key=lambda x: x.ingestion_mb_7d or 0.0, reverse=True):
            ingest_str = f"{tbl.ingestion_mb_7d:,.1f} MB" if tbl.ingestion_mb_7d is not None else "0.0 MB"
            conn_str = ", ".join(tbl.connectors) if tbl.connectors else "Custom/Direct"
            tg_str = "✓" if tbl.has_time_generated else "❌ Missing"
            lines.append(f"| `{tbl.name}` | {tbl.domain} | {conn_str} | `{tbl.column_count}` | {ingest_str} | {tg_str} |")

        # Pillar 2: IOCs
        if ioc_report and hunting_plan:
            lines.extend(["", "---", "", "## 2. Threat Intelligence & IOC Operationalization", ""])
            lines.append("### Indicator Inventory by Type")
            lines.append("| IOC Type | Count | Telemetry Search Status |")
            lines.append("| :--- | :--- | :--- |")
            for ioc_t, count in sorted(ioc_report.by_type.items(), key=lambda x: x[1], reverse=True):
                matched = any(m.ioc_type.value == ioc_t for m in hunting_plan.matched_search_targets)
                status = "✓ Telemetry Available" if matched else "⚠ No Target Tables Ingesting"
                lines.append(f"| `{ioc_t}` | `{count:,}` | {status} |")

            lines.append("")
            lines.append("### Generated KQL Threat Hunting Queries")
            lines.append("The following KQL hunting queries have been dynamically compiled for tables actively present in this workspace:")

            for item in hunting_plan.matched_search_targets:
                lines.append(f"#### Hunting for `{item.ioc_type.value}` in `{item.table}` (`{item.target_column}`)")
                lines.append(f"*{item.description}*")
                lines.append("```kusto")
                lines.append(item.kql_query)
                lines.append("```")
                lines.append("")

        # Pillar 3: Notifications
        if gap_report:
            lines.extend(["", "---", "", "## 3. Notification & Alert Gap Analysis", ""])

            if gap_report.high_priority_gaps:
                lines.append("### High Priority Operational Findings")
                for finding in gap_report.high_priority_gaps:
                    lines.append(f"- 🔴 **Alert:** {finding}")
                lines.append("")

            if gap_report.unmonitored_sources:
                lines.append("### Unmonitored Data Sources (Ingesting without Detection Rules)")
                lines.append("| Table Name | Domain | Ingestion Volume (7d) | Risk |")
                lines.append("| :--- | :--- | :--- | :--- |")
                for u in gap_report.unmonitored_sources:
                    lines.append(f"| `{u.table_name}` | {u.domain} | `{u.ingestion_mb_7d:.1f} MB` | High Blindspot |")
                lines.append("")

        # Recommendations
        if recommendations:
            lines.extend(["", "---", "", "## 4. Remediation & Notification Action Plan", ""])
            lines.append("| Priority Area | Recommended Action | Implementation Type | Rationale |")
            lines.append("| :--- | :--- | :--- | :--- |")
            for rec in recommendations:
                lines.append(f"| **{rec.category}** | {rec.title} | `{rec.action_type}` | {rec.rationale} |")

        lines.extend([
            "",
            "---",
            "*Report produced by [sentinel-ops](https://github.com/SixFiveMil/Sentinel-Inventory) - Open-source Microsoft Sentinel operationalization toolkit.*",
        ])

        return "\n".join(lines)

    def write_report_files(
        self,
        output_dir: Path,
        schema_report: WorkspaceSchemaReport,
        health: SchemaHealthAssessment,
        ioc_report: Optional[IOCPostureReport] = None,
        hunting_plan: Optional[WorkspaceHuntingPlan] = None,
        gap_report: Optional[NotificationGapReport] = None,
        recommendations: Optional[List[RecommendationItem]] = None,
        sanitize: bool = False,
    ) -> Dict[str, Path]:
        """Writes both sanitized JSON and Markdown reports to output_dir."""
        output_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

        md_content = self.generate_markdown(
            schema_report=schema_report,
            health=health,
            ioc_report=ioc_report,
            hunting_plan=hunting_plan,
            gap_report=gap_report,
            recommendations=recommendations,
            sanitize=sanitize,
        )

        md_path = output_dir / f"sentinel_assessment_{timestamp}.md"
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(md_content)

        # Build clean JSON payload
        raw_json_dict: Dict[str, Any] = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "workspace_id": schema_report.workspace_id,
            "workspace_name": schema_report.workspace_name,
            "subscription_id": schema_report.subscription_id,
            "resource_group": schema_report.resource_group,
            "tables": [
                {
                    "name": t.name,
                    "domain": t.domain,
                    "connectors": t.connectors,
                    "columns": [c.name for c in t.columns],
                    "ingestion_mb_7d": t.ingestion_mb_7d,
                    "has_time_generated": t.has_time_generated,
                }
                for t in schema_report.tables
            ],
            "health": {
                "active_tables": health.active_tables_7d,
                "dormant_tables": health.dormant_tables,
                "total_ingestion_mb_7d": health.total_ingestion_mb_7d,
                "missing_domains": health.missing_critical_domains,
            },
        }

        if ioc_report:
            raw_json_dict["ioc_posture"] = {
                "total": ioc_report.total_indicators,
                "active": ioc_report.active_indicators,
                "by_type": ioc_report.by_type,
            }

        if gap_report:
            raw_json_dict["gap_analysis"] = {
                "unmonitored_sources": [u.table_name for u in gap_report.unmonitored_sources],
                "unactioned_incidents": gap_report.unactioned_incidents_warning,
                "high_priority_gaps": gap_report.high_priority_gaps,
            }

        final_json_dict = self.sanitizer.sanitize_dict(raw_json_dict) if sanitize else raw_json_dict
        json_path = output_dir / f"sentinel_assessment_{timestamp}.json"
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(final_json_dict, f, indent=2)

        return {"markdown": md_path, "json": json_path}
