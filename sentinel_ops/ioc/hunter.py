"""
Threat Intelligence hunting query and correlation generator.
Matches IOC types against telemetry tables that actually exist in the target workspace.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Set

from sentinel_ops.ioc.models import IOC_TELEMETRY_MAPPINGS, IOCType, TelemetrySearchTarget


@dataclass
class HuntingPlanItem:
    ioc_type: IOCType
    table: str
    target_column: str
    table_is_present: bool
    description: str
    kql_query: str


@dataclass
class WorkspaceHuntingPlan:
    available_tables: List[str]
    matched_search_targets: List[HuntingPlanItem] = field(default_factory=list)
    unsupported_targets: List[HuntingPlanItem] = field(default_factory=list)
    consolidated_queries: Dict[str, str] = field(default_factory=dict)


class IOCHunter:
    """Generates targeted KQL hunting queries for matching IOCs against active workspace telemetry."""

    @staticmethod
    def generate_hunting_plan(
        existing_tables: List[str],
        active_ioc_types: List[IOCType],
        lookback_days: int = 7,
    ) -> WorkspaceHuntingPlan:
        table_set = {t.lower() for t in existing_tables}
        plan = WorkspaceHuntingPlan(available_tables=existing_tables)

        for ioc_type in active_ioc_types:
            targets = IOC_TELEMETRY_MAPPINGS.get(ioc_type, [])
            for target in targets:
                is_present = target.table.lower() in table_set
                kql = IOCHunter._build_kql_query(ioc_type, target, lookback_days)

                item = HuntingPlanItem(
                    ioc_type=ioc_type,
                    table=target.table,
                    target_column=target.target_column,
                    table_is_present=is_present,
                    description=target.description,
                    kql_query=kql,
                )

                if is_present:
                    plan.matched_search_targets.append(item)
                else:
                    plan.unsupported_targets.append(item)

        # Build consolidated queries per IOC type for active tables
        plan.consolidated_queries = IOCHunter._build_consolidated_queries(
            plan.matched_search_targets, lookback_days
        )
        return plan

    @staticmethod
    def _build_kql_query(ioc_type: IOCType, target: TelemetrySearchTarget, lookback_days: int) -> str:
        """Builds an optimized KQL query joining ThreatIntelligenceIndicator with target table."""
        if ioc_type == IOCType.IPV4:
            return (
                f"// Match IP IOCs against {target.table}.{target.target_column}\n"
                f"let lookback = {lookback_days}d;\n"
                f"let ip_iocs = ThreatIntelligenceIndicator\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"| where Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())\n"
                f"| summarize arg_max(TimeGenerated, *) by IndicatorId\n"
                f"| extend IOC_IP = coalesce(NetworkIP, NetworkDestinationIP, NetworkSourceIP)\n"
                f"| where isnotempty(IOC_IP)\n"
                f"| project IndicatorId, IOC_IP, ThreatType, ConfidenceScore, Description;\n"
                f"{target.table}\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"| where isnotempty({target.target_column})\n"
                f"| join kind=inner (ip_iocs) on $left.{target.target_column} == $right.IOC_IP\n"
                f"| project TimeGenerated, {target.target_column}, ThreatType, ConfidenceScore, Description"
            )

        if ioc_type == IOCType.DOMAIN:
            return (
                f"// Match Domain IOCs against {target.table}.{target.target_column}\n"
                f"let lookback = {lookback_days}d;\n"
                f"let domain_iocs = ThreatIntelligenceIndicator\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"| where Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())\n"
                f"| summarize arg_max(TimeGenerated, *) by IndicatorId\n"
                f"| where isnotempty(DomainName)\n"
                f"| project IndicatorId, IOC_Domain=tolower(DomainName), ThreatType, ConfidenceScore, Description;\n"
                f"{target.table}\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"| extend TargetDomain = tolower({target.target_column})\n"
                f"| where isnotempty(TargetDomain)\n"
                f"| join kind=inner (domain_iocs) on $left.TargetDomain == $right.IOC_Domain\n"
                f"| project TimeGenerated, TargetDomain, ThreatType, ConfidenceScore, Description"
            )

        if ioc_type == IOCType.URL:
            return (
                f"// Match URL IOCs against {target.table}.{target.target_column}\n"
                f"let lookback = {lookback_days}d;\n"
                f"let url_iocs = ThreatIntelligenceIndicator\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"| where Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())\n"
                f"| summarize arg_max(TimeGenerated, *) by IndicatorId\n"
                f"| where isnotempty(Url)\n"
                f"| project IndicatorId, IOC_Url=tolower(Url), ThreatType, ConfidenceScore, Description;\n"
                f"{target.table}\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"| extend TargetUrl = tolower({target.target_column})\n"
                f"| where isnotempty(TargetUrl)\n"
                f"| join kind=inner (url_iocs) on $left.TargetUrl == $right.IOC_Url\n"
                f"| project TimeGenerated, TargetUrl, ThreatType, ConfidenceScore, Description"
            )

        if ioc_type in (IOCType.FILE_HASH_SHA256, IOCType.FILE_HASH_MD5):
            hash_col = "SHA256" if ioc_type == IOCType.FILE_HASH_SHA256 else "MD5"
            return (
                f"// Match {hash_col} Hash IOCs against {target.table}.{target.target_column}\n"
                f"let lookback = {lookback_days}d;\n"
                f"let hash_iocs = ThreatIntelligenceIndicator\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"| where Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())\n"
                f"| summarize arg_max(TimeGenerated, *) by IndicatorId\n"
                f"| where isnotempty(FileHashValue)\n"
                f"| project IndicatorId, IOC_Hash=tolower(FileHashValue), ThreatType, ConfidenceScore, Description;\n"
                f"{target.table}\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"| extend TargetHash = tolower({target.target_column})\n"
                f"| where isnotempty(TargetHash)\n"
                f"| join kind=inner (hash_iocs) on $left.TargetHash == $right.IOC_Hash\n"
                f"| project TimeGenerated, TargetHash, ThreatType, ConfidenceScore, Description"
            )

        if ioc_type == IOCType.EMAIL:
            return (
                f"// Match Email IOCs against {target.table}.{target.target_column}\n"
                f"let lookback = {lookback_days}d;\n"
                f"let email_iocs = ThreatIntelligenceIndicator\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"| where Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())\n"
                f"| summarize arg_max(TimeGenerated, *) by IndicatorId\n"
                f"| where isnotempty(EmailSenderAddress)\n"
                f"| project IndicatorId, IOC_Email=tolower(EmailSenderAddress), ThreatType, ConfidenceScore, Description;\n"
                f"{target.table}\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"| extend TargetEmail = tolower({target.target_column})\n"
                f"| where isnotempty(TargetEmail)\n"
                f"| join kind=inner (email_iocs) on $left.TargetEmail == $right.IOC_Email\n"
                f"| project TimeGenerated, TargetEmail, ThreatType, ConfidenceScore, Description"
            )

        return f"// Query for {ioc_type.value} on {target.table}"

    @staticmethod
    def _build_consolidated_queries(matched_targets: List[HuntingPlanItem], lookback_days: int) -> Dict[str, str]:
        consolidated: Dict[str, str] = {}
        for item in matched_targets:
            key = f"{item.ioc_type.value} -> {item.table}.{item.target_column}"
            consolidated[key] = item.kql_query
        return consolidated
