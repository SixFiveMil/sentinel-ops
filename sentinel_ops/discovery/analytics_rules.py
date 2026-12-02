"""
Analytics rules discovery and dependency mapping.

Collects complete rule definitions and dependencies:
- Rule metadata (name, ID, severity, kind)
- KQL and execution configuration
- Entity mappings
- Table and field dependencies
- Automation and playbook associations
- Alert and incident metrics
"""

import json
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from abc import ABC, abstractmethod


@dataclass
class EntityMapping:
    """MITRE entity mapping for detection rules."""
    entity_type: str
    field_path: str


@dataclass
class MitreMapping:
    """MITRE ATT&CK mapping."""
    tactic: str
    technique: str
    sub_technique: Optional[str] = None


@dataclass
class AnalyticsRule:
    """Complete definition of an analytics rule."""
    name: str
    rule_id: str
    display_name: str
    description: Optional[str]
    
    # Rule configuration
    enabled: bool
    severity: str  # Informational, Low, Medium, High, Critical
    kind: str  # Scheduled, NRT, Fusion, ML, MicrosoftSecurity
    
    # Execution
    query_frequency: Optional[str]
    query_period: Optional[str]
    kql_query: str
    
    # Dependencies
    tables_referenced: List[str]
    functions_referenced: List[str]
    watchlists_referenced: List[str]
    
    # Mappings
    entity_mappings: List[EntityMapping]
    mitre_mappings: List[MitreMapping]
    
    # Alert configuration
    trigger_operator: str
    trigger_threshold: int
    
    # Incident creation
    alert_rule_template_id: Optional[str]
    group_by_fields: List[str]
    
    # Automation
    associated_automation_rules: List[str]
    associated_playbooks: List[str]
    
    # Operational metrics
    alert_count_30d: int
    alert_count_90d: int
    incident_count_30d: int
    incident_count_90d: int
    false_positive_rate: Optional[float]
    
    # Maintenance
    last_modified_utc: str
    created_utc: str
    last_execution_status: Optional[str]
    last_execution_utc: Optional[str]


@dataclass
class RuleToTableDependency:
    """Maps a rule to tables and fields it uses."""
    rule_id: str
    rule_name: str
    
    table_dependencies: Dict[str, List[str]] = field(default_factory=dict)
    function_dependencies: List[str] = field(default_factory=list)
    entity_mapping_fields: Dict[str, List[str]] = field(default_factory=dict)
    automation_impact: List[str] = field(default_factory=list)


@dataclass
class AnalyticsRulesOutput:
    """Container for analytics rules discovery output."""
    discovery_timestamp_utc: str
    workspace_id: str
    workspace_name: str
    
    rules_discovered: int
    rules_enabled: int
    rules_disabled: int
    
    rules: List[AnalyticsRule]
    rule_dependencies: List[RuleToTableDependency]
    
    discovery_duration_seconds: float
    collection_errors: List[Dict[str, str]] = field(default_factory=list)


class AnalyticsRulesDataProvider(ABC):
    """Abstract provider for analytics rules from Sentinel."""
    
    @abstractmethod
    def get_all_rules(self) -> List[AnalyticsRule]:
        """Retrieve all analytics rules."""
        pass
    
    @abstractmethod
    def parse_kql_dependencies(self, kql: str) -> Dict[str, List[str]]:
        """
        Parse KQL to extract table and field references.
        
        Returns:
            Dict with 'tables' and 'fields' keys
        """
        pass


class SampleAnalyticsRulesProvider(AnalyticsRulesDataProvider):
    """Sample provider with realistic rule examples."""
    
    def get_all_rules(self) -> List[AnalyticsRule]:
        """Return sample analytics rules."""
        return [
            AnalyticsRule(
                name="Suspicious_Process_Creation",
                rule_id="rule-001",
                display_name="Suspicious Process Creation",
                description="Detects suspicious process creation patterns",
                enabled=True,
                severity="High",
                kind="Scheduled",
                query_frequency="PT5M",
                query_period="PT1H",
                kql_query="SecurityEvent | where EventID == 4688 | where NewProcessName has_any ('powershell.exe', 'cmd.exe')",
                tables_referenced=["SecurityEvent"],
                functions_referenced=[],
                watchlists_referenced=[],
                entity_mappings=[
                    EntityMapping("Host", "Computer"),
                    EntityMapping("Account", "Account"),
                ],
                mitre_mappings=[
                    MitreMapping("Execution", "T1086", "PowerShell"),
                ],
                trigger_operator="GreaterThan",
                trigger_threshold=5,
                alert_rule_template_id="12345",
                group_by_fields=["Computer", "Account"],
                associated_automation_rules=["auto-rule-001"],
                associated_playbooks=["PB-Alert-Email"],
                alert_count_30d=142,
                alert_count_90d=418,
                incident_count_30d=8,
                incident_count_90d=24,
                false_positive_rate=0.12,
                last_modified_utc=datetime.now(timezone.utc).isoformat() + "Z",
                created_utc=(datetime.now(timezone.utc).isoformat()) + "Z",
                last_execution_status="Succeeded",
                last_execution_utc=datetime.now(timezone.utc).isoformat() + "Z",
            ),
            AnalyticsRule(
                name="Brute_Force_Against_User_Account",
                rule_id="rule-002",
                display_name="Brute Force Against User Account",
                description="Detects multiple failed sign-in attempts",
                enabled=True,
                severity="Medium",
                kind="Scheduled",
                query_frequency="PT15M",
                query_period="PT1H",
                kql_query="SigninLogs | where ResultType == '50058' | summarize count() by UserPrincipalName | where count_ > 10",
                tables_referenced=["SigninLogs"],
                functions_referenced=[],
                watchlists_referenced=[],
                entity_mappings=[
                    EntityMapping("Account", "UserPrincipalName"),
                ],
                mitre_mappings=[
                    MitreMapping("Credential Access", "T1110", "Brute Force"),
                ],
                trigger_operator="GreaterThan",
                trigger_threshold=10,
                alert_rule_template_id="23456",
                group_by_fields=["UserPrincipalName"],
                associated_automation_rules=["auto-rule-002"],
                associated_playbooks=[],
                alert_count_30d=28,
                alert_count_90d=74,
                incident_count_30d=3,
                incident_count_90d=9,
                false_positive_rate=0.08,
                last_modified_utc=datetime.now(timezone.utc).isoformat() + "Z",
                created_utc=(datetime.now(timezone.utc).isoformat()) + "Z",
                last_execution_status="Succeeded",
                last_execution_utc=datetime.now(timezone.utc).isoformat() + "Z",
            ),
            AnalyticsRule(
                name="Rare_Office_Activity",
                rule_id="rule-003",
                display_name="Rare Office Activity",
                description="Detects unusual Office 365 activities",
                enabled=True,
                severity="Low",
                kind="Scheduled",
                query_frequency="PT1H",
                query_period="PT24H",
                kql_query="OfficeActivity | where Operation in ('Add-MailboxPermission', 'Set-Mailbox') | summarize by UserId",
                tables_referenced=["OfficeActivity"],
                functions_referenced=[],
                watchlists_referenced=[],
                entity_mappings=[
                    EntityMapping("Account", "UserId"),
                ],
                mitre_mappings=[
                    MitreMapping("Persistence", "T1098", "Account Manipulation"),
                ],
                trigger_operator="GreaterThan",
                trigger_threshold=0,
                alert_rule_template_id="34567",
                group_by_fields=["UserId"],
                associated_automation_rules=[],
                associated_playbooks=["PB-Teams-Notify"],
                alert_count_30d=15,
                alert_count_90d=42,
                incident_count_30d=1,
                incident_count_90d=3,
                false_positive_rate=0.33,
                last_modified_utc=datetime.now(timezone.utc).isoformat() + "Z",
                created_utc=(datetime.now(timezone.utc).isoformat()) + "Z",
                last_execution_status="Succeeded",
                last_execution_utc=datetime.now(timezone.utc).isoformat() + "Z",
            ),
        ]
    
    def parse_kql_dependencies(self, kql: str) -> Dict[str, List[str]]:
        """Simple regex-based KQL parsing (sample only)."""
        import re
        
        # Find table names (simplified regex)
        table_pattern = r'\b([A-Za-z_][A-Za-z0-9_]*)\s*\|'
        tables = re.findall(table_pattern, kql)
        
        # Find common functions
        function_pattern = r'\b(where|summarize|project|join|extend|union)\b'
        functions = re.findall(function_pattern, kql)
        
        return {
            "tables": list(set(tables)),
            "functions": list(set(functions)),
        }


class AnalyticsRulesCollector:
    """Orchestrates analytics rules discovery."""
    
    def __init__(self, provider: AnalyticsRulesDataProvider):
        self.provider = provider
    
    def collect(
        self,
        workspace_id: str,
        workspace_name: str,
    ) -> AnalyticsRulesOutput:
        """
        Collect all analytics rules and their dependencies.
        
        Args:
            workspace_id: Log Analytics workspace ID
            workspace_name: Log Analytics workspace name
            
        Returns:
            AnalyticsRulesOutput with complete rule inventory
        """
        start_time = datetime.now(timezone.utc)
        errors: List[Dict[str, str]] = []
        
        try:
            rules = self.provider.get_all_rules()
        except Exception as e:
            rules = []
            errors.append({
                "operation": "get_all_rules",
                "error": str(e),
            })
        
        # Build dependency map
        dependencies: List[RuleToTableDependency] = []
        for rule in rules:
            dep = RuleToTableDependency(
                rule_id=rule.rule_id,
                rule_name=rule.name,
                table_dependencies={
                    table: rule.tables_referenced
                    for table in rule.tables_referenced
                },
                function_dependencies=rule.functions_referenced,
                entity_mapping_fields={
                    em.entity_type: [em.field_path]
                    for em in rule.entity_mappings
                },
                automation_impact=rule.associated_automation_rules,
            )
            dependencies.append(dep)
        
        enabled_count = sum(1 for r in rules if r.enabled)
        disabled_count = len(rules) - enabled_count
        
        duration = (datetime.now(timezone.utc) - start_time).total_seconds()
        
        return AnalyticsRulesOutput(
            discovery_timestamp_utc=start_time.isoformat() + "Z",
            workspace_id=workspace_id,
            workspace_name=workspace_name,
            rules_discovered=len(rules),
            rules_enabled=enabled_count,
            rules_disabled=disabled_count,
            rules=rules,
            rule_dependencies=dependencies,
            discovery_duration_seconds=duration,
            collection_errors=errors,
        )
    
    def to_json(self, output: AnalyticsRulesOutput) -> str:
        """Serialize output to JSON."""
        return json.dumps(
            asdict(output),
            indent=2,
            default=str,
        )
