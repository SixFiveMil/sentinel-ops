# Discovery Module

Enhanced Sentinel discovery system for enabling intelligent Security Copilot agents with structured, machine-readable operational context.

## Overview

The discovery module transforms the existing Sentinel assessment into a comprehensive knowledge base that agents can use to make informed decisions without requiring blind mutation authority.

**Key Innovation:** Instead of letting agents query the workspace directly (risky), agents load pre-validated discovery data that provides complete inventory and dependency information.

## Modules

### 1. `table_quality.py`

Profiles Log Analytics tables for data freshness and field usability.

**Key Classes:**
- `TableQualityProfile` - Metrics for a single table
- `TableQualityCollector` - Orchestrates collection
- `SampleTableQualityProvider` - Demo data provider
- `TableQualityDataProvider` - Abstract base for real providers

**Output:** `table-quality.json`

```python
from sentinel_ops.discovery.table_quality import TableQualityCollector, SampleTableQualityProvider

collector = TableQualityCollector(SampleTableQualityProvider())
output = collector.collect("workspace-id", "workspace-name")
json_str = collector.to_json(output)
```

---

### 2. `analytics_rules.py`

Inventories analytics rules with complete definitions and dependency mapping.

**Key Classes:**
- `AnalyticsRule` - Rule definition with KQL, severity, entity mappings
- `RuleToTableDependency` - Dependency map showing tables/fields affected
- `AnalyticsRulesCollector` - Orchestrates collection
- `SampleAnalyticsRulesProvider` - Demo data provider
- `AnalyticsRulesDataProvider` - Abstract base for real providers

**Output:** `analytics-rules.json`

```python
from sentinel_ops.discovery.analytics_rules import AnalyticsRulesCollector, SampleAnalyticsRulesProvider

collector = AnalyticsRulesCollector(SampleAnalyticsRulesProvider())
output = collector.collect("workspace-id", "workspace-name")
```

---

### 3. `automation_inventory.py`

Inventories automation rules, playbooks, and their execution metrics.

**Key Classes:**
- `AutomationRuleDefinition` - Automation rule with conditions and actions
- `PlaybookDefinition` - Logic App playbook with connections and metrics
- `AutomationInventoryCollector` - Orchestrates collection
- `SampleAutomationProvider` - Demo data provider
- `AutomationDataProvider` - Abstract base for real providers

**Output:** `automation-inventory.json`

```python
from sentinel_ops.discovery.automation_inventory import AutomationInventoryCollector, SampleAutomationProvider

collector = AutomationInventoryCollector(SampleAutomationProvider())
output = collector.collect("workspace-id", "workspace-name")
```

---

### 4. `incident_baseline.py`

Collects incident and alert trends for 30-90 day baseline analysis.

**Key Classes:**
- `IncidentMetrics` - Aggregated incident statistics
- `RuleIncidentStat` - Per-rule incident generation statistics
- `IncidentBaselineCollector` - Orchestrates collection
- `SampleIncidentProvider` - Demo data provider
- `IncidentDataProvider` - Abstract base for real providers

**Output:** `incident-baseline.json`

```python
from sentinel_ops.discovery.incident_baseline import IncidentBaselineCollector, SampleIncidentProvider

collector = IncidentBaselineCollector(SampleIncidentProvider())
output = collector.collect("workspace-id", "workspace-name", days=30)
```

---

### 5. `environment_context.py`

Maintains environment context: known systems, approved accounts, maintenance windows, watchlists.

**Key Classes:**
- `EnvironmentSystem` - Tier-classified infrastructure
- `ApprovedAccount` - Whitelist of service and user accounts
- `ApprovedNetwork` - Approved IP ranges
- `MaintenanceWindow` - Planned maintenance with affected systems/rules
- `WatchlistReference` - References to existing watchlists
- `EnvironmentContextCollector` - Orchestrates collection
- `SampleEnvironmentContextProvider` - Demo data provider
- `EnvironmentContextDataProvider` - Abstract base for real providers

**Output:** `environment-context.json`

```python
from sentinel_ops.discovery.environment_context import EnvironmentContextCollector, SampleEnvironmentContextProvider

collector = EnvironmentContextCollector(SampleEnvironmentContextProvider())
output = collector.collect("workspace-id", "workspace-name")
```

---

### 6. `schemas.py`

JSON schema validators for all discovery outputs.

**Key Classes:**
- `SchemaValidator` - Basic validation functions
- `validate_json_file()` - File-level validation

**Schemas Defined:**
- `TABLE_QUALITY_SCHEMA`
- `ANALYTICS_RULES_SCHEMA`
- `AUTOMATION_INVENTORY_SCHEMA`
- `INCIDENT_BASELINE_SCHEMA`
- `ENVIRONMENT_CONTEXT_SCHEMA`

```python
from sentinel_ops.discovery.schemas import SchemaValidator, validate_json_file
from pathlib import Path

# Validate a discovery file
is_valid, errors = SchemaValidator.validate_table_quality(data)

# Or validate from file
is_valid, errors = validate_json_file(
    Path("output/discovery/table-quality.json"),
    SchemaValidator.validate_table_quality
)
```

---

### 7. `orchestrator.py`

Master orchestrator that coordinates all discovery modules.

**Key Classes:**
- `DiscoveryOrchestrator` - Coordinates all collectors
- `main()` - CLI entry point

**Usage:**

```python
from sentinel_ops.discovery.orchestrator import DiscoveryOrchestrator
from pathlib import Path

orchestrator = DiscoveryOrchestrator(
    output_directory=Path("output/discovery"),
    use_sample_data=True,  # Use sample data for testing
)

results = orchestrator.run_discovery(
    workspace_id="12345678-1234-1234-1234-123456789abc",
    workspace_name="sec-ops-workspace-prod",
    incident_lookback_days=30,
)

# Generate summary report
report = orchestrator.generate_summary_report(results)
```

**CLI Usage:**

```bash
# With sample data (no Azure auth required)
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "12345678-1234-1234-1234-123456789abc" \
    --workspace-name "sec-ops-workspace-prod" \
    --output-dir "output/discovery"

# With live workspace (requires az login)
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "12345678-1234-1234-1234-123456789abc" \
    --workspace-name "sec-ops-workspace-prod" \
    --output-dir "output/discovery" \
    --live \
    --incident-lookback 30
```

---

## Discovery Workflow

```
Discovery Orchestrator
├─ 1. TableQualityCollector
│  └─ Outputs: table-quality.json
│
├─ 2. AnalyticsRulesCollector
│  └─ Outputs: analytics-rules.json
│
├─ 3. AutomationInventoryCollector
│  └─ Outputs: automation-inventory.json
│
├─ 4. IncidentBaselineCollector
│  └─ Outputs: incident-baseline.json
│
├─ 5. EnvironmentContextCollector
│  └─ Outputs: environment-context.json
│
└─ 6. Schema Validation
   └─ Validates all outputs
```

## Example: Building an Agent

Here's how an agent would use discovery data:

```python
import json
from pathlib import Path

# Load discovery data
with open("output/discovery/analytics-rules.json") as f:
    rules_data = json.load(f)

# Example: Agent analyzing rule quality
def analyze_rule_quality():
    rules = rules_data["rules"]
    
    for rule in rules:
        if not rule["enabled"]:
            print(f"Skipping disabled rule: {rule['name']}")
            continue
        
        # Calculate conversion rate
        alerts_30d = rule["alert_count_30d"]
        incidents_30d = rule["incident_count_30d"]
        conversion = (incidents_30d / alerts_30d * 100) if alerts_30d > 0 else 0
        
        # Identify problems
        if conversion < 2:
            print(f"⚠ {rule['name']}: Very low incident conversion ({conversion:.1f}%)")
            print(f"   False-positive rate: {rule['false_positive_rate']*100:.1f}%")
            print(f"   Alerts: {alerts_30d}, Incidents: {incidents_30d}")
            print(f"   Recommendation: Review entity mappings and tuning thresholds\n")

analyze_rule_quality()
```

## Data Providers: Real vs. Sample

### Sample Data Provider

For testing and development (no Azure authentication required):

```python
from sentinel_ops.discovery.table_quality import SampleTableQualityProvider

provider = SampleTableQualityProvider()
profile = provider.query_table_metrics("SecurityEvent", lookback_days=7)
```

### Real Data Provider (Future Implementation)

For production use with live workspace:

```python
from sentinel_ops.discovery.table_quality import TableQualityDataProvider

class LiveTableQualityProvider(TableQualityDataProvider):
    def __init__(self, workspace_id, auth_token):
        self.workspace_id = workspace_id
        self.auth_token = auth_token
    
    def query_table_metrics(self, table_name, lookback_days=7):
        # Execute KQL against live workspace
        # Return TableQualityProfile
        pass
```

## Priority Tables

The discovery system includes these priority tables by default:

**Authentication & Identity:**
- `SigninLogs`
- `AADNonInteractiveUserSignInLogs`
- `AADServicePrincipalSignInLogs`
- `AuditLogs`

**Events & Telemetry:**
- `SecurityEvent`
- `WindowsEvent`

**ASIM Normalized:**
- `ASimAuthenticationEventLogs`
- `ASimProcessEventLogs`
- `ASimFileEventLogs`
- `ASimDnsActivityLogs`
- `ASimNetworkSessionLogs`
- `ASimRegistryEventLogs`

**Office & Collaboration:**
- `OfficeActivity`
- `MicrosoftGraphActivityLogs`

**Third-Party Integrations:**
- `DuoAuthentication_CL`
- `ProofpointPODMessage_CL`
- `ProofpointPODMailLog_CL`
- `CrowdStrikeAlertsV2_CL`
- `CrowdStrikeDetectionsV2_CL`

## Output File Structure

Each discovery module produces a structured JSON file. Files include:

- `discovery_timestamp_utc` - When discovery ran
- `workspace_id` and `workspace_name` - Target workspace
- Module-specific content
- `discovery_duration_seconds` - Execution time
- `collection_errors` - Any errors encountered during discovery

## Validation

All outputs are validated against JSON schemas:

```python
from sentinel_ops.discovery.schemas import validate_json_file
from pathlib import Path

files_to_validate = [
    ("table-quality.json", SchemaValidator.validate_table_quality),
    ("analytics-rules.json", SchemaValidator.validate_analytics_rules),
    ("automation-inventory.json", SchemaValidator.validate_automation_inventory),
    ("incident-baseline.json", SchemaValidator.validate_incident_baseline),
    ("environment-context.json", SchemaValidator.validate_environment_context),
]

for filename, validator in files_to_validate:
    is_valid, errors = validate_json_file(
        Path("output/discovery") / filename,
        validator
    )
    if not is_valid:
        print(f"{filename}: INVALID")
        for error in errors:
            print(f"  - {error}")
    else:
        print(f"{filename}: OK")
```

## Performance Considerations

**Sample Data Mode:** ~2-5 seconds per complete discovery run

**Live Workspace Mode (Future):** 
- Table quality query (~30 seconds for 20 tables)
- Analytics rules query (~10 seconds)
- Automation rules query (~5 seconds)
- Incident baseline query (~60 seconds for 30-90 days)
- Environment context query (~5 seconds)
- **Total:** ~2-3 minutes

## Testing

Run the discovery orchestrator with sample data:

```bash
cd /path/to/sentinel-ops
python -m pytest tests/test_discovery.py -v
```

Or manually test:

```python
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "test" \
    --workspace-name "test-workspace"
```

## Next Steps

1. **Review DISCOVERY_GUIDE.md** for detailed usage patterns
2. **Build your first agent** using a discovery output file
3. **Implement live workspace providers** when ready for production
4. **Extend with custom discovery modules** for your SOC's specific needs

## References

- [Discovery Guide](./DISCOVERY_GUIDE.md)
- [Assessment Report Guide](./RUNBOOK.md)
- [Microsoft Sentinel Documentation](https://learn.microsoft.com/en-us/azure/sentinel/)
