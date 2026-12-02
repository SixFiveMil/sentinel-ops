"""
Table quality and field usability profiler for Log Analytics workspaces.

Collects per-table metrics:
- Row counts and ingestion velocity
- TimeGenerated distribution
- Field population percentages
- Ingestion latency percentiles
- Sanitized sample rows
- Schema change detection
"""

import json
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from abc import ABC, abstractmethod


@dataclass
class LatencyPercentiles:
    """Ingestion latency percentiles in minutes."""
    p50: float
    p95: float
    p99: float


@dataclass
class FieldMetrics:
    """Population and usage metrics for a table field."""
    name: str
    population_percent: float
    distinct_count: Optional[int] = None
    type: Optional[str] = None
    is_indexed: bool = False


@dataclass
class TableQualityProfile:
    """Quality profile for a single Log Analytics table."""
    table_name: str
    lookback_days: int
    record_count_24h: int
    record_count_7d: int
    record_count_30d: int
    first_event_utc: str
    last_event_utc: str
    
    # Ingestion metrics
    latency_minutes: LatencyPercentiles
    avg_ingestion_velocity_per_hour: float
    
    # Field metrics
    important_fields: List[FieldMetrics]
    total_fields: int
    indexed_fields: int
    
    # Data quality
    null_field_count: int
    sample_rows: List[Dict[str, Any]]
    
    # Schema tracking
    schema_change_detected: bool
    last_schema_change_utc: Optional[str]
    
    # Operational context
    primary_sources: List[str]
    source_count: int
    primary_product_types: List[str]
    

@dataclass
class TableQualityOutput:
    """Container for table quality discovery output."""
    discovery_timestamp_utc: str
    workspace_id: str
    workspace_name: str
    
    tables_profiled: int
    tables: List[TableQualityProfile]
    
    discovery_duration_seconds: float
    collection_errors: List[Dict[str, str]]


class TableQualityDataProvider(ABC):
    """Abstract provider for table quality data from Log Analytics."""
    
    @abstractmethod
    def query_table_metrics(
        self,
        table_name: str,
        lookback_days: int = 7,
    ) -> Optional[TableQualityProfile]:
        """
        Query metrics for a single table.
        
        Args:
            table_name: Name of the table in Log Analytics
            lookback_days: Number of days to analyze (1, 7, 30)
            
        Returns:
            TableQualityProfile or None if table is empty/unavailable
        """
        pass


class SampleTableQualityProvider(TableQualityDataProvider):
    """Sample/mock data provider for testing without a live workspace."""
    
    PRIORITY_TABLES = [
        "SecurityEvent",
        "WindowsEvent",
        "ASimAuthenticationEventLogs",
        "ASimProcessEventLogs",
        "ASimFileEventLogs",
        "ASimDnsActivityLogs",
        "ASimNetworkSessionLogs",
        "ASimRegistryEventLogs",
        "SigninLogs",
        "AADNonInteractiveUserSignInLogs",
        "AADServicePrincipalSignInLogs",
        "AuditLogs",
        "OfficeActivity",
        "MicrosoftGraphActivityLogs",
        "DuoAuthentication_CL",
        "ProofpointPODMessage_CL",
        "ProofpointPODMailLog_CL",
        "CrowdStrikeAlertsV2_CL",
        "CrowdStrikeDetectionsV2_CL",
    ]
    
    def query_table_metrics(
        self,
        table_name: str,
        lookback_days: int = 7,
    ) -> Optional[TableQualityProfile]:
        """Generate sample metrics for demonstration."""
        
        # Sample metrics vary by table type
        metrics_by_table = {
            "SecurityEvent": {
                "record_count_24h": 450000,
                "record_count_7d": 2800000,
                "latency_p50": 2.1,
                "latency_p95": 7.8,
                "latency_p99": 18.4,
                "important_fields": [
                    FieldMetrics("Computer", 100.0, 150, "string", True),
                    FieldMetrics("EventID", 100.0, 90, "int", True),
                    FieldMetrics("Account", 82.4, 320, "string", True),
                    FieldMetrics("IpAddress", 43.1, 2100, "string", False),
                    FieldMetrics("CommandLine", 61.7, 50000, "string", False),
                ],
                "primary_sources": ["Domain Controller 1", "Domain Controller 2", "Member Servers"],
                "primary_products": ["Windows Server", "Windows 10", "Windows 11"],
            },
            "WindowsEvent": {
                "record_count_24h": 320000,
                "record_count_7d": 2240000,
                "latency_p50": 1.8,
                "latency_p95": 5.2,
                "latency_p99": 14.1,
                "important_fields": [
                    FieldMetrics("Computer", 99.9, 120, "string", True),
                    FieldMetrics("EventID", 99.8, 150, "int", True),
                    FieldMetrics("UserName", 71.3, 280, "string", True),
                    FieldMetrics("IpAddress", 38.2, 1800, "string", False),
                ],
                "primary_sources": ["All Windows Systems"],
                "primary_products": ["Windows Server 2019", "Windows Server 2022"],
            },
            "SigninLogs": {
                "record_count_24h": 85000,
                "record_count_7d": 595000,
                "latency_p50": 3.2,
                "latency_p95": 12.1,
                "latency_p99": 42.3,
                "important_fields": [
                    FieldMetrics("UserPrincipalName", 100.0, 450, "string", True),
                    FieldMetrics("AppDisplayName", 100.0, 140, "string", True),
                    FieldMetrics("IPAddress", 100.0, 5600, "string", True),
                    FieldMetrics("ResultType", 100.0, 8, "string", True),
                    FieldMetrics("ConditionalAccessPolicies", 23.4, 85, "dynamic", False),
                ],
                "primary_sources": ["Microsoft Entra ID"],
                "primary_products": ["Azure AD"],
            },
            "AuditLogs": {
                "record_count_24h": 42000,
                "record_count_7d": 294000,
                "latency_p50": 4.1,
                "latency_p95": 15.3,
                "latency_p99": 48.9,
                "important_fields": [
                    FieldMetrics("OperationName", 100.0, 230, "string", True),
                    FieldMetrics("InitiatedBy", 95.2, 380, "dynamic", True),
                    FieldMetrics("TargetResources", 100.0, 2400, "dynamic", True),
                    FieldMetrics("Result", 100.0, 3, "string", False),
                ],
                "primary_sources": ["Microsoft Entra ID"],
                "primary_products": ["Azure AD"],
            },
            "OfficeActivity": {
                "record_count_24h": 125000,
                "record_count_7d": 875000,
                "latency_p50": 5.4,
                "latency_p95": 22.1,
                "latency_p99": 72.3,
                "important_fields": [
                    FieldMetrics("UserId", 100.0, 520, "string", True),
                    FieldMetrics("Operation", 100.0, 180, "string", True),
                    FieldMetrics("ObjectId", 92.1, 15600, "string", False),
                    FieldMetrics("ClientIP", 88.3, 8200, "string", False),
                ],
                "primary_sources": ["Microsoft 365"],
                "primary_products": ["Exchange Online", "SharePoint Online", "Teams"],
            },
        }
        
        if table_name not in metrics_by_table:
            # Return None for tables not in sample data
            return None
        
        metrics = metrics_by_table[table_name]
        now = datetime.now(timezone.utc)
        last_event = now - timedelta(minutes=5)
        first_event = now - timedelta(days=lookback_days)
        
        return TableQualityProfile(
            table_name=table_name,
            lookback_days=lookback_days,
            record_count_24h=metrics["record_count_24h"],
            record_count_7d=metrics["record_count_7d"],
            record_count_30d=int(metrics["record_count_7d"] * 4.3),
            first_event_utc=first_event.isoformat() + "Z",
            last_event_utc=last_event.isoformat() + "Z",
            latency_minutes=LatencyPercentiles(
                p50=metrics["latency_p50"],
                p95=metrics["latency_p95"],
                p99=metrics["latency_p99"],
            ),
            avg_ingestion_velocity_per_hour=metrics["record_count_24h"] / 24,
            important_fields=metrics["important_fields"],
            total_fields=len(metrics["important_fields"]) + 8,
            indexed_fields=sum(1 for f in metrics["important_fields"] if f.is_indexed),
            null_field_count=0,
            sample_rows=[
                {
                    "TimeGenerated": now.isoformat() + "Z",
                    "note": "Sample row (sensitive data omitted for demonstration)",
                }
            ],
            schema_change_detected=False,
            last_schema_change_utc=None,
            primary_sources=metrics["primary_sources"],
            source_count=len(metrics["primary_sources"]),
            primary_product_types=metrics["primary_products"],
        )


class TableQualityCollector:
    """Orchestrates table quality discovery and report generation."""
    
    def __init__(
        self,
        provider: TableQualityDataProvider,
        priority_tables: Optional[List[str]] = None,
    ):
        self.provider = provider
        self.priority_tables = priority_tables or SampleTableQualityProvider.PRIORITY_TABLES
    
    def collect(
        self,
        workspace_id: str,
        workspace_name: str,
        lookback_days: int = 7,
    ) -> TableQualityOutput:
        """
        Collect table quality metrics for all priority tables.
        
        Args:
            workspace_id: Log Analytics workspace ID (GUID)
            workspace_name: Log Analytics workspace name
            lookback_days: Number of days to analyze (1, 7, 30)
            
        Returns:
            TableQualityOutput with profiles for all available tables
        """
        start_time = datetime.now(timezone.utc)
        profiles: List[TableQualityProfile] = []
        errors: List[Dict[str, str]] = []
        
        for table_name in self.priority_tables:
            try:
                profile = self.provider.query_table_metrics(table_name, lookback_days)
                if profile:
                    profiles.append(profile)
            except Exception as e:
                errors.append({
                    "table": table_name,
                    "error": str(e),
                })
        
        duration = (datetime.now(timezone.utc) - start_time).total_seconds()
        
        return TableQualityOutput(
            discovery_timestamp_utc=start_time.isoformat() + "Z",
            workspace_id=workspace_id,
            workspace_name=workspace_name,
            tables_profiled=len(profiles),
            tables=profiles,
            discovery_duration_seconds=duration,
            collection_errors=errors,
        )
    
    def to_json(self, output: TableQualityOutput) -> str:
        """Serialize output to JSON."""
        return json.dumps(
            asdict(output),
            indent=2,
            default=str,
        )
