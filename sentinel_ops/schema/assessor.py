"""
Evaluates workspace schema health, visibility domains, and connector coverage.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from sentinel_ops.schema.collector import TableInfo, WorkspaceSchemaReport

CRITICAL_VISIBILITY_DOMAINS = ["Identity", "Endpoint", "Network", "Cloud"]


@dataclass
class SchemaHealthAssessment:
    total_tables: int
    active_tables_7d: int
    dormant_tables: int
    total_ingestion_mb_7d: float
    domain_coverage: Dict[str, bool] = field(default_factory=dict)
    missing_critical_domains: List[str] = field(default_factory=list)
    custom_log_count: int = 0
    hygiene_findings: List[str] = field(default_factory=list)


class SchemaAssessor:
    """Performs analytical assessment on discovered workspace schemas."""

    @staticmethod
    def assess(report: WorkspaceSchemaReport) -> SchemaHealthAssessment:
        active_count = 0
        dormant_count = 0
        total_mb = 0.0
        custom_count = 0
        findings: List[str] = []

        present_domains = set(report.domain_breakdown.keys())

        for tbl in report.tables:
            if tbl.name.endswith("_CL"):
                custom_count += 1

            if not tbl.has_time_generated:
                findings.append(f"Table '{tbl.name}' lacks standard TimeGenerated column.")

            if tbl.ingestion_mb_7d is not None and tbl.ingestion_mb_7d > 0:
                active_count += 1
                total_mb += tbl.ingestion_mb_7d
            else:
                dormant_count += 1

        # Check critical domains
        coverage: Dict[str, bool] = {}
        missing_domains: List[str] = []
        for domain in CRITICAL_VISIBILITY_DOMAINS:
            is_present = domain in present_domains and report.domain_breakdown.get(domain, 0) > 0
            coverage[domain] = is_present
            if not is_present:
                missing_domains.append(domain)
                findings.append(f"Visibility Gap: No active telemetry detected for security domain '{domain}'.")

        return SchemaHealthAssessment(
            total_tables=report.total_tables,
            active_tables_7d=active_count,
            dormant_tables=dormant_count,
            total_ingestion_mb_7d=round(total_mb, 2),
            domain_coverage=coverage,
            missing_critical_domains=missing_domains,
            custom_log_count=custom_count,
            hygiene_findings=findings,
        )
