# Sentinel Discovery for Security Copilot Agents

This guide explains the enhanced discovery modules that enable intelligent Security Copilot agent development by providing structured, machine-readable inventory data about your Microsoft Sentinel workspace.

## Overview

The discovery system generates five machine-readable JSON files that provide the operational context needed to build production-quality Security Copilot agents without granting them blind mutation authority.

### Why Discovery First?

Building reliable Security Copilot agents requires:

1. **Factual baseline**: Current rules, tables, field population, automation status
2. **Operational context**: Known systems, approved accounts, maintenance windows
3. **Performance metrics**: Incident trends, alert grouping, false-positive rates
4. **Dependency mapping**: Which rules use which tables and fields

Without this discovery data, agents cannot reliably distinguish:
- Tables with no detection rules because they're intentionally investigative vs. unmonitored
- Alerts that group-by-incident as intended vs. excessive duplication
- Benign activity approved in watchlists vs. novel threats
- Planned maintenance windows vs. unexpected detection gaps

## Discovery Output Files

### 1. table-quality.json

**Purpose:** Field usability and data freshness profiles for priority tables

**When to use:** Building **Sentinel Telemetry Analyst** agents that:
- Monitor data ingestion health
- Alert when field population drops
- Identify latency issues
- Track schema changes

**Key metrics per table:**
- 24-hour, 7-day, 30-day record counts
- Ingestion latency percentiles (p50, p95, p99)
- Field population percentages for important fields
- Distinct source count
- Sample rows (sanitized)

**Example schema:**
```json
{
  "table_name": "SecurityEvent",
  "record_count_24h": 450000,
  "record_count_7d": 2800000,
  "last_event_utc": "2026-12-02T17:00:00Z",
  "latency_minutes": {
    "p50": 2.1,
    "p95": 7.8,
    "p99": 18.4
  },
  "important_fields": [
    {
      "name": "Computer",
      "population_percent": 100.0,
      "is_indexed": true
    },
    {
      "name": "Account",
      "population_percent": 82.4,
      "is_indexed": true
    }
  ]
}
```

**Agent use case:**
> "SecurityEvent.Account population fell from 96% to 11% in the last 7 days. This impacts rules A, B, and C. Recommend checking domain controller connectors and validating the Windows Security log collector."

---

### 2. analytics-rules.json

**Purpose:** Complete analytics rule definitions and dependency mappings

**When to use:** Building **Detection Coverage Reviewer** agents that:
- Assess whether rules cover detection gaps
- Identify rules generating excess noise
- Recommend rule tuning
- Validate entity mappings

**Key metadata per rule:**
- KQL query and execution frequency
- Severity and kind (Scheduled, NRT, Fusion, ML)
- Alert threshold and grouping
- Associated automation and playbooks
- Alert and incident counts (30/90 days)
- False-positive rate
- Entity mappings and MITRE ATT&CK techniques
- Table and field dependencies

**Example schema:**
```json
{
  "rule_id": "rule-001",
  "name": "Suspicious_Process_Creation",
  "display_name": "Suspicious Process Creation",
  "enabled": true,
  "severity": "High",
  "kind": "Scheduled",
  "kql_query": "SecurityEvent | where EventID == 4688 | ...",
  "tables_referenced": ["SecurityEvent"],
  "entity_mappings": [
    {"entity_type": "Host", "field_path": "Computer"},
    {"entity_type": "Account", "field_path": "Account"}
  ],
  "mitre_mappings": [
    {"tactic": "Execution", "technique": "T1086"}
  ],
  "alert_count_30d": 142,
  "incident_count_30d": 8,
  "false_positive_rate": 0.12,
  "associated_automation_rules": ["auto-rule-001"],
  "associated_playbooks": ["PB-Alert-Email"]
}
```

**Agent use case:**
> "Rule 'Suspicious Process Creation' generated 142 alerts but only 8 incidents (5.6% grouping ratio). False-positive rate is 12%. Recommend checking entity mappings to ensure proper grouping by Computer+Account. Also verify automation rule 'auto-rule-001' is deduplicating correctly."

---

### 3. automation-inventory.json

**Purpose:** Automation rules, playbooks, and their execution metrics

**When to use:** Building **Incident Response Automation Reviewer** agents that:
- Assess automation coverage
- Identify playbooks with high failure rates
- Recommend automation improvements
- Validate incident field updates

**Key metadata:**
- Automation rule trigger, conditions, and actions
- Playbook API connections and permissions
- Execution counts and success rates (30 days)
- Associated rules and their severity filters
- Average execution duration

**Example schema:**
```json
{
  "automation_rules": [
    {
      "automation_rule_id": "auto-rule-001",
      "name": "High Severity Email Alert",
      "enabled": true,
      "order": 1,
      "trigger_type": "Incident",
      "conditions": [
        {
          "property_name": "Severity",
          "operator": "Equals",
          "property_values": ["High", "Critical"]
        }
      ],
      "actions": [
        {
          "action_type": "RunPlaybook",
          "playbook_resource_id": "/.../playbooks/Send-Alert-Email"
        }
      ],
      "executions_30d": 142,
      "successful_executions_30d": 138,
      "failed_executions_30d": 3,
      "avg_execution_duration_ms": 2340.5
    }
  ],
  "playbooks": [
    {
      "playbook_id": "pb-001",
      "name": "Send-Alert-Email",
      "enabled": true,
      "api_connections": ["office365"],
      "invocations_30d": 138,
      "failed_invocations_30d": 2
    }
  ]
}
```

**Agent use case:**
> "Automation rule 'High Severity Email Alert' has a 2.1% failure rate (3 failures in 142 executions). The 'Send-Alert-Email' playbook succeeded 98.5% of the time. Recommend investigating the 3 failed rule executions to see if they correlate with Office 365 API availability issues."

---

### 4. incident-baseline.json

**Purpose:** 30-90 day incident and alert trends

**When to use:** Building **Incident Pattern Analyzer** agents that:
- Understand your SOC's operational baseline
- Identify anomalies in incident volume
- Assess rule quality by closure classification
- Track response time trends

**Key metrics:**
- Incident counts by severity and status
- Closure classifications (True Positive, False Positive, Benign, etc.)
- Mean and median response/closure times
- Alert-to-incident grouping percentage
- Top rule generators
- Duplicate and reopened incident counts

**Example schema:**
```json
{
  "analysis_period_days": 30,
  "metrics": {
    "total_incidents": 437,
    "closed_incidents": 408,
    "reopened_incidents": 6,
    "critical_incidents": 12,
    "high_incidents": 98,
    "true_positive_count": 312,
    "false_positive_count": 98,
    "mean_acknowledgment_time_minutes": 45.3,
    "median_closure_time_hours": 12.4,
    "total_alerts": 2847,
    "grouped_alerts": 1920,
    "grouped_percent": 67.4
  },
  "top_rule_generators": [
    {
      "rule_id": "rule-001",
      "rule_name": "Suspicious Process Creation",
      "alerts_generated": 342,
      "incidents_created": 28,
      "true_positive_rate": 0.82,
      "false_positive_rate": 0.12
    }
  ],
  "closure_reasons": {
    "True Positive - Remediated": 198,
    "False Positive - Benign Activity": 98,
    "False Positive - Rule Tuning Needed": 24
  }
}
```

**Agent use case:**
> "Over the past 30 days, your SOC closed 408 of 437 incidents (93% closure rate). Your top incident generator is 'Anomalous Sign-in Patterns' with 1,240 alerts creating 98 incidents (7.9% conversion). That rule has a 28% false-positive rate, the highest of your top 4 generators. I recommend reviewing recent tuning changes or running a sample query to identify the main false-positive sources."

---

### 5. environment-context.json

**Purpose:** Known systems, approved accounts, maintenance windows, and suppression context

**When to use:** Building **Alert Suppression and Context** agents that:
- Apply rule suppressions during maintenance
- Whitelist known-benign activity
- Avoid alerting on approved penetration testing
- Correlate infrastructure tier with incident severity

**Key content:**
- Tier 0, Tier 1, Tier 2 system classifications
- Approved service accounts and break-glass accounts
- Approved network ranges (NAT, VPN, Partner, Datacenter)
- Maintenance windows (recurring and one-time)
- Existing watchlists with item counts

**Example schema:**
```json
{
  "systems": [
    {
      "system_id": "sys-dc-001",
      "name": "Primary Domain Controller",
      "tier": "Tier0",
      "classification": "DomainController",
      "computer_names": ["DC-PRIMARY-01"],
      "ipv4_addresses": ["192.168.1.10"],
      "is_critical": true
    }
  ],
  "approved_accounts": [
    {
      "account_id": "acc-001",
      "account_name": "CONTOSO\\ADSync",
      "account_type": "ServicePrincipal",
      "is_service_account": true,
      "purpose": "AD-to-Cloud synchronization"
    }
  ],
  "approved_networks": [
    {
      "network_id": "net-002",
      "name": "VPN Egress",
      "ipv4_cidrs": ["203.0.113.0/24"],
      "purpose": "VPN"
    }
  ],
  "maintenance_windows": [
    {
      "window_id": "maint-001",
      "name": "Monthly Patch Tuesday",
      "start_utc": "2026-12-02T02:00:00Z",
      "end_utc": "2026-12-02T04:00:00Z",
      "affected_systems": ["sys-sql-001"],
      "affected_rules": ["rule-001", "rule-002"]
    }
  ]
}
```

**Agent use case:**
> "Incoming alert from 'Unusual Sign-in Pattern' for account 'CONTOSO\\ADSync'. This account is in my approved-accounts list (Service Principal: AD-to-Cloud sync). The activity is from VPN range 203.0.113.0/24 (approved). This appears to be benign, but I recommend opening it for analyst review rather than auto-closing, since cloud sync patterns can legitimately vary."

---

## Running Discovery

### Quick Start (Sample Data)

```bash
cd C:\Dev\sentinel-ops

# Generate sample discovery output (no live workspace required)
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "12345678-1234-1234-1234-123456789abc" \
    --workspace-name "sec-ops-workspace-prod" \
    --output-dir "output/discovery"
```

### With Live Workspace (Future)

When live workspace providers are implemented:

```bash
# Requires Azure authentication (az login)
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "12345678-1234-1234-1234-123456789abc" \
    --workspace-name "sec-ops-workspace-prod" \
    --output-dir "output/discovery" \
    --live \
    --incident-lookback 30
```

### Output

```
discovery/output/
├── table-quality.json
├── analytics-rules.json
├── automation-inventory.json
├── incident-baseline.json
├── environment-context.json
└── discovery-summary.md
```

---

## Using Discovery with Security Copilot Agents

### Agent Architecture Pattern

Each agent should follow this pattern:

1. **Load** the appropriate discovery JSON file
2. **Parse** to build internal context
3. **Validate** user request against context (e.g., "can I modify this rule?")
4. **Execute** with full knowledge of dependencies
5. **Report** changes with impact analysis

### Example: Telemetry Analyst Agent

```python
from sentinel_ops.discovery.table_quality import TableQualityCollector

# Load discovery output
with open("output/discovery/table-quality.json") as f:
    table_quality = json.load(f)

# User: "Why are we missing data from SecurityEvent?"
# Agent response:
sec_event = next(t for t in table_quality["tables"] if t["table_name"] == "SecurityEvent")

if sec_event["record_count_24h"] == 0:
    agent_response = f"""
    SecurityEvent table is NOT receiving data in the last 24 hours.
    
    Last ingestion: {sec_event['last_event_utc']}
    
    This impacts:
    - SecurityEvent depends on Windows Event Collector connector
    - Affects rules: rule-001 (Suspicious Process), rule-002 (Brute Force)
    
    Recommended checks:
    1. Verify Windows Defender agent is running on all servers
    2. Check Log Analytics agent connectivity
    3. Review connector logs in Sentinel > Data Connectors
    """
```

### Recommended Agent Roles

Build three initial agents:

#### 1. Sentinel Telemetry Analyst
Uses: `table-quality.json`

Responsibilities:
- Alert on data freshness issues
- Track field population changes
- Identify ingestion delays
- Recommend data source troubleshooting

Guardrails:
- Read-only access to queries and workspace metadata
- Cannot disable data collectors
- Must explain impact on dependent rules

#### 2. Detection Coverage Reviewer
Uses: `analytics-rules.json` + `incident-baseline.json`

Responsibilities:
- Assess detection gaps for MITRE techniques
- Recommend rule tuning based on false-positive rates
- Identify rules with low incident conversion
- Validate entity mapping quality

Guardrails:
- Read-only access to rules and execution history
- Cannot modify rules without analyst approval
- Must show before/after comparison

#### 3. Incident Pattern Analyzer
Uses: `incident-baseline.json` + `automation-inventory.json`

Responsibilities:
- Identify anomalies in incident volume
- Track closure time trends
- Analyze automation success rates
- Recommend playbook improvements

Guardrails:
- Read-only access to incident history
- Cannot close or reassign incidents
- Must escalate unusual patterns to analysts

---

## Schema Validation

All discovery outputs are validated against JSON schemas:

```python
from sentinel_ops.discovery.schemas import SchemaValidator

# Validate a discovery file
is_valid, errors = SchemaValidator.validate_table_quality(data)

if not is_valid:
    print(f"Validation errors: {errors}")
```

---

## Next Steps: Building Agents

1. **Review the discovery output files** to understand your workspace structure
2. **Choose your first agent role** (Telemetry Analyst, Coverage Reviewer, or Pattern Analyzer)
3. **Load the relevant discovery JSON** as your agent's knowledge base
4. **Implement guardrails** that reference the discovery data
5. **Test with sample scenarios** (agent should reference real tables, rules, etc. from your discovery)
6. **Deploy read-only** agents first; add mutation capabilities only after validation

---

## Troubleshooting

### Discovery runs but reports low metrics

- **Sample data mode:** You're using `--use-sample-data` (default). Provide `--live` and authenticate with `az login` to query your actual workspace.
- **Empty tables:** Some tables may genuinely have no recent data. Check if the connector is enabled.

### Agent cannot find referenced table

- **Mismatch:** Agent is using old discovery data. Re-run discovery after enabling new data sources.
- **Case sensitivity:** Table names are case-sensitive in KQL but stored as-is in discovery.

### High false-positive rate in incident baseline

- **Rule tuning:** Agent should recommend adjusting trigger thresholds or entity mappings.
- **Maintenance correlation:** Cross-reference with `environment-context.json` maintenance windows.

---

## Extending Discovery

Add custom discovery modules by implementing the `DataProvider` abstract class:

```python
from sentinel_ops.discovery.table_quality import TableQualityDataProvider

class YourCustomProvider(TableQualityDataProvider):
    def query_table_metrics(self, table_name: str, lookback_days: int):
        # Your implementation connecting to Live Workspace
        pass
```

---

## Security and Privacy

The discovery system includes sensitive infrastructure data. Follow these practices:

- **Sanitize sample rows:** Only include mock data, never real credentials or usernames
- **Alias systems:** Use tier/classification instead of real hostnames when possible
- **Control access:** Store discovery JSON in secure, access-controlled locations
- **Audit agent mutations:** All agent modifications must be logged and approachable

---

## References

- [Assessment Report Guide](./RUNBOOK.md)
- [Contributing Guidelines](./CONTRIBUTING.md)
- [Microsoft Sentinel Architecture Best Practices](https://learn.microsoft.com/en-us/azure/sentinel/best-practices)
