"""
Automation rules and playbook inventory discovery.

Collects automation configuration:
- Automation rule definitions and state
- Logic App and playbook metadata
- Trigger, condition, and action mappings
- Execution metrics and health
"""

import json
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from abc import ABC, abstractmethod


@dataclass
class AutomationAction:
    """An action in an automation rule."""
    action_type: str  # Automation rule action type (e.g., "RunPlaybook", "UpdateIncident")
    name: Optional[str] = None
    playbook_resource_id: Optional[str] = None
    incident_fields_updated: List[str] = field(default_factory=list)


@dataclass
class AutomationCondition:
    """A condition in an automation rule."""
    property_name: str
    operator: str
    property_values: List[str]


@dataclass
class AutomationRuleDefinition:
    """Complete automation rule definition."""
    automation_rule_id: str
    name: str
    
    enabled: bool
    order: int
    
    # Trigger
    trigger_type: str  # e.g., "Incident"
    
    # Conditions
    conditions: List[AutomationCondition]
    
    # Actions
    actions: List[AutomationAction]
    
    # Configuration
    expiration_utc: Optional[str]
    
    # Operational
    created_utc: str
    last_modified_utc: str
    created_by: Optional[str]
    last_modified_by: Optional[str]
    
    # Execution metrics (last 30 days)
    executions_30d: int
    successful_executions_30d: int
    failed_executions_30d: int
    timeout_executions_30d: int
    throttled_executions_30d: int
    
    avg_execution_duration_ms: Optional[float]
    
    # Triggers
    triggered_by_severities: List[str]
    triggered_by_rules: List[str]


@dataclass
class PlaybookDefinition:
    """Metadata for a Logic App playbook."""
    playbook_id: str
    name: str
    
    enabled: bool
    
    # API connections used
    api_connections: List[str]  # e.g., ["office365", "teams", "servicenow"]
    
    # Permissions
    required_permissions: List[str]
    
    # Operational
    created_utc: str
    last_modified_utc: str
    
    # Execution metrics (last 30 days)
    invocations_30d: int
    successful_invocations_30d: int
    failed_invocations_30d: int
    
    avg_execution_duration_ms: Optional[float]
    
    # Related automation rules
    automation_rules: List[str]


@dataclass
class AutomationInventoryOutput:
    """Container for automation discovery output."""
    discovery_timestamp_utc: str
    workspace_id: str
    workspace_name: str
    
    automation_rules_discovered: int
    automation_rules_enabled: int
    automation_rules_disabled: int
    
    playbooks_discovered: int
    playbooks_enabled: int
    playbooks_disabled: int
    
    automation_rules: List[AutomationRuleDefinition]
    playbooks: List[PlaybookDefinition]
    
    discovery_duration_seconds: float
    collection_errors: List[Dict[str, str]] = field(default_factory=list)


class AutomationDataProvider(ABC):
    """Abstract provider for automation configuration."""
    
    @abstractmethod
    def get_automation_rules(self) -> List[AutomationRuleDefinition]:
        """Retrieve all automation rules."""
        pass
    
    @abstractmethod
    def get_playbooks(self) -> List[PlaybookDefinition]:
        """Retrieve all playbooks."""
        pass


class SampleAutomationProvider(AutomationDataProvider):
    """Sample provider with realistic automation examples."""
    
    def get_automation_rules(self) -> List[AutomationRuleDefinition]:
        """Return sample automation rules."""
        return [
            AutomationRuleDefinition(
                automation_rule_id="auto-rule-001",
                name="High Severity Email Alert",
                enabled=True,
                order=1,
                trigger_type="Incident",
                conditions=[
                    AutomationCondition(
                        property_name="Severity",
                        operator="Equals",
                        property_values=["High", "Critical"],
                    ),
                ],
                actions=[
                    AutomationAction(
                        action_type="RunPlaybook",
                        name="Send-Alert-Email",
                        playbook_resource_id="/subscriptions/.../playbooks/Send-Alert-Email",
                    ),
                ],
                expiration_utc=None,
                created_utc=datetime.now(timezone.utc).isoformat() + "Z",
                last_modified_utc=datetime.now(timezone.utc).isoformat() + "Z",
                created_by="admin@contoso.com",
                last_modified_by="admin@contoso.com",
                executions_30d=142,
                successful_executions_30d=138,
                failed_executions_30d=3,
                timeout_executions_30d=1,
                throttled_executions_30d=0,
                avg_execution_duration_ms=2340.5,
                triggered_by_severities=["High", "Critical"],
                triggered_by_rules=["rule-001", "rule-002"],
            ),
            AutomationRuleDefinition(
                automation_rule_id="auto-rule-002",
                name="Teams Notification for Medium Incidents",
                enabled=True,
                order=2,
                trigger_type="Incident",
                conditions=[
                    AutomationCondition(
                        property_name="Severity",
                        operator="Equals",
                        property_values=["Medium"],
                    ),
                ],
                actions=[
                    AutomationAction(
                        action_type="RunPlaybook",
                        name="Post-to-Teams",
                        playbook_resource_id="/subscriptions/.../playbooks/Post-to-Teams",
                    ),
                ],
                expiration_utc=None,
                created_utc=datetime.now(timezone.utc).isoformat() + "Z",
                last_modified_utc=datetime.now(timezone.utc).isoformat() + "Z",
                created_by="admin@contoso.com",
                last_modified_by="admin@contoso.com",
                executions_30d=287,
                successful_executions_30d=283,
                failed_executions_30d=4,
                timeout_executions_30d=0,
                throttled_executions_30d=0,
                avg_execution_duration_ms=1850.2,
                triggered_by_severities=["Medium"],
                triggered_by_rules=["rule-003"],
            ),
        ]
    
    def get_playbooks(self) -> List[PlaybookDefinition]:
        """Return sample playbooks."""
        return [
            PlaybookDefinition(
                playbook_id="pb-001",
                name="Send-Alert-Email",
                enabled=True,
                api_connections=["office365"],
                required_permissions=["Mail.Send"],
                created_utc=datetime.now(timezone.utc).isoformat() + "Z",
                last_modified_utc=datetime.now(timezone.utc).isoformat() + "Z",
                invocations_30d=138,
                successful_invocations_30d=136,
                failed_invocations_30d=2,
                avg_execution_duration_ms=1200.3,
                automation_rules=["auto-rule-001"],
            ),
            PlaybookDefinition(
                playbook_id="pb-002",
                name="Post-to-Teams",
                enabled=True,
                api_connections=["teams", "office365"],
                required_permissions=["Team.ReadWrite", "TeamMessages.Send"],
                created_utc=datetime.now(timezone.utc).isoformat() + "Z",
                last_modified_utc=datetime.now(timezone.utc).isoformat() + "Z",
                invocations_30d=283,
                successful_invocations_30d=281,
                failed_invocations_30d=2,
                avg_execution_duration_ms=950.7,
                automation_rules=["auto-rule-002"],
            ),
        ]


class AutomationInventoryCollector:
    """Orchestrates automation inventory discovery."""
    
    def __init__(self, provider: AutomationDataProvider):
        self.provider = provider
    
    def collect(
        self,
        workspace_id: str,
        workspace_name: str,
    ) -> AutomationInventoryOutput:
        """
        Collect automation rules and playbooks.
        
        Args:
            workspace_id: Log Analytics workspace ID
            workspace_name: Log Analytics workspace name
            
        Returns:
            AutomationInventoryOutput with complete inventory
        """
        start_time = datetime.now(timezone.utc)
        errors: List[Dict[str, str]] = []
        
        # Get automation rules
        try:
            rules = self.provider.get_automation_rules()
        except Exception as e:
            rules = []
            errors.append({
                "operation": "get_automation_rules",
                "error": str(e),
            })
        
        # Get playbooks
        try:
            playbooks = self.provider.get_playbooks()
        except Exception as e:
            playbooks = []
            errors.append({
                "operation": "get_playbooks",
                "error": str(e),
            })
        
        enabled_rules = sum(1 for r in rules if r.enabled)
        disabled_rules = len(rules) - enabled_rules
        
        enabled_playbooks = sum(1 for p in playbooks if p.enabled)
        disabled_playbooks = len(playbooks) - enabled_playbooks
        
        duration = (datetime.now(timezone.utc) - start_time).total_seconds()
        
        return AutomationInventoryOutput(
            discovery_timestamp_utc=start_time.isoformat() + "Z",
            workspace_id=workspace_id,
            workspace_name=workspace_name,
            automation_rules_discovered=len(rules),
            automation_rules_enabled=enabled_rules,
            automation_rules_disabled=disabled_rules,
            playbooks_discovered=len(playbooks),
            playbooks_enabled=enabled_playbooks,
            playbooks_disabled=disabled_playbooks,
            automation_rules=rules,
            playbooks=playbooks,
            discovery_duration_seconds=duration,
            collection_errors=errors,
        )
    
    def to_json(self, output: AutomationInventoryOutput) -> str:
        """Serialize output to JSON."""
        return json.dumps(
            asdict(output),
            indent=2,
            default=str,
        )
