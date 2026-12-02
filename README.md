# Sentinel Operations Toolkit (`sentinel-ops` & `SentinelOps`)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![PowerShell 5.1+ & 7+](https://img.shields.io/badge/PowerShell-5.1%20%7C%207+-blue.svg)](https://github.com/PowerShell/PowerShell)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![Zero-PII Guarded](https://img.shields.io/badge/Security-Zero--PII-green.svg)](#privacy--zero-pii-guarantee)

A modular, environment-agnostic open-source toolkit designed to operationalize security telemetry inside **Microsoft Sentinel**. Available as both an **idiomatic PowerShell module** (`SentinelOps`) and a **Python CLI package** (`sentinel-ops`).

---

## The Three Operational Pillars

```
                     ┌─────────────────────────────────────────┐
                     │          sentinel-ops Toolkit           │
                     │         (PowerShell & Python)           │
                     └────────────────────┬────────────────────┘
                                          │
         ┌────────────────────────────────┼────────────────────────────────┐
         │                                │                                │
         ▼                                ▼                                ▼
┌─────────────────┐             ┌──────────────────┐             ┌──────────────────┐
│    Pillar 1     │             │     Pillar 2     │             │     Pillar 3     │
│  Schema & Data  │             │   Threat Intel   │             │   Notification   │
│     Sources     │             │   IOC Hunting    │             │   & Alert Gaps   │
└────────┬────────┘             └────────┬─────────┘             └────────┬─────────┘
         │                               │                                │
         ▼                               ▼                                ▼
• Discover active tables        • Extract & assess IOCs          • Audit alert rules
• Map to data connectors        • Profile confidence/types       • Audit automation rules
• 7-day ingestion volumes       • Dynamic KQL hunting for        • Unmonitored source gaps
• Zero raw data/PII dumps         tables actively ingesting      • Incident playbook plans
```

### Pillar 1: Schema & Data Source Assessment
* **Active Table Discovery:** Queries ingestion metadata (`Usage` table and KQL catalogs) to identify active vs. dormant tables without scanning entire databases.
* **Connector & Solution Catalog:** Maps tables to standard Microsoft Sentinel data connectors (Defender XDR, CEF/Syslog, Entra ID, CloudTrail, etc.).
* **Zero-PII Schema Parsing:** Safely queries column definitions via KQL `getschema`. Never pulls or stores raw log rows or customer payloads.

### Pillar 2: Threat Intelligence & IOC Operationalization
* **IOC Inventory Profiling:** Analyzes active indicators in `ThreatIntelligenceIndicator` (IPv4, Domains, URLs, File Hashes, Emails) by expiration, confidence, and threat category.
* **Environment-Aware Hunting Generator:** Cross-references active IOC types with the tables that *actually exist* in your target workspace, compiling targeted, production-ready KQL queries for SOC hunting.

### Pillar 3: Notification & Alert Gap Analysis
* **Data Source Blindspots:** Detects tables with active ingestion that have zero detection rules enabled.
* **Unactioned Incident Detection:** Identifies alert rules that trigger incidents without any automation rules or notification playbooks (email, Teams, Slack, ServiceNow).
* **TI Correlation Gaps:** Flags when threat intelligence is present without corresponding correlation analytics rules.
* **Remediation Action Plan:** Recommends concrete Logic App playbooks and Content Hub rule templates.

---

## 🆕 Discovery Module: Security Copilot Agent Enablement

The **Discovery** system provides structured, machine-readable operational context for building intelligent Security Copilot agents. Instead of letting agents query the workspace directly (risky), agents load validated discovery data with complete inventory and dependency information.

### Five Discovery Outputs

1. **`table-quality.json`** – Field population, ingestion latency, freshness profiles for all priority tables
2. **`analytics-rules.json`** – Complete rule definitions with KQL, entity mappings, false-positive rates, automation associations
3. **`automation-inventory.json`** – Automation rules, playbooks, API connections, and execution metrics
4. **`incident-baseline.json`** – 30-day incident & alert trends, closure classifications, response times
5. **`environment-context.json`** – Known systems, approved accounts, maintenance windows, watchlists

### Three Production-Ready Agents (Included)

```python
from sentinel_ops.discovery.orchestrator import DiscoveryOrchestrator

# Generate discovery data
orchestrator = DiscoveryOrchestrator()
results = orchestrator.run_discovery(
    workspace_id="12345678-1234-1234-1234-123456789abc",
    workspace_name="sec-ops-workspace-prod"
)
```

**Agent 1: Sentinel Telemetry Analyst**
- Monitors data quality and freshness
- Alerts on field population drops
- Uses: `table-quality.json`

**Agent 2: Detection Coverage Reviewer**
- Assesses rule quality by conversion rate & false-positive rate
- Recommends tuning strategies
- Uses: `analytics-rules.json` + `incident-baseline.json`

**Agent 3: Incident Pattern Analyzer**
- Identifies SOC baseline patterns and anomalies
- Tracks automation effectiveness
- Uses: `incident-baseline.json` + `automation-inventory.json`

### Quick Start

```bash
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "12345678-1234-1234-1234-123456789abc" \
    --workspace-name "sec-ops-workspace-prod"
```

**🆕 Live Mode** – Query your actual Sentinel workspace:

```bash
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "12345678-1234-1234-1234-123456789abc" \
    --workspace-name "sec-ops-workspace-prod" \
    --subscription-id "87654321-4321-4321-4321-cba987654321" \
    --resource-group "my-resource-group" \
    --live
```

**Documentation:**
- 📖 [Discovery Guide](./DISCOVERY_GUIDE.md) – Complete usage reference
- 🚀 [Live Discovery Quick Start](./LIVE_QUICK_START.md) – Get live data in 30 seconds
- 📋 [Live Discovery Guide](./LIVE_DISCOVERY_GUIDE.md) – Full setup & troubleshooting
- 🤖 [Agent Examples](./AGENT_EXAMPLES.md) – 3 complete agent implementations
- 📚 [Discovery Module README](./sentinel_ops/discovery/README.md) – API documentation

---

## Privacy & Zero-PII Guarantee

`sentinel-ops` is engineered for public collaboration and security auditing:
1. **No Live Data Dumps:** The tool strictly inspects schemas and metadata. It never executes `take 10` or saves raw user logs.
2. **Deterministic Sanitization:** With the `-Sanitize` (PowerShell) or `--sanitize` (Python) flag, all Azure Subscription IDs, Tenant IDs, Workspace IDs, and emails are aliased into safe synthetic identifiers (e.g., `SUB-001`, `WORKSPACE-001`).
3. **Strict Git Safeguards:** All output directories (`output/`, `results/`), logs, and environment configurations are excluded via `.gitignore`.

---

## PowerShell Module Usage (`SentinelOps`)

Built for enterprise Windows environments, Azure Cloud Shell, and PowerShell 5.1/7+.

### 1. Import the Module

```powershell
Import-Module .\powershell\SentinelOps\SentinelOps.psd1 -Force
```

### 2. Try the Offline Demo

Run the 3-pillar assessment immediately with simulated enterprise telemetry (no Azure credentials required):

```powershell
Invoke-SentinelOpsAssessment -Demo -Sanitize
```

### 3. Pipeline Workflows

#### Inspect Active Tables and Domains
```powershell
Get-SentinelSchema -WorkspaceId <CUSTOMER_GUID> | Format-Table TableName, Domain, ColumnCount, IngestionMB7d -AutoSize
```

#### Pipe Active Tables Directly into KQL Hunting Query Generator
```powershell
Get-SentinelSchema -WorkspaceId <CUSTOMER_GUID> | New-SentinelIOCHuntingQuery -LookbackDays 14 | Out-GridView
```

#### Audit Notification & Alert Blindspots
```powershell
Get-SentinelSchema -WorkspaceId <CUSTOMER_GUID> | Get-SentinelNotificationGap -SubscriptionId <SUB_GUID> -ResourceGroupName <RG_NAME> -WorkspaceName <WS_NAME>
```

#### Full End-to-End Operational Assessment
```powershell
$assessment = Invoke-SentinelOpsAssessment `
    -WorkspaceId <CUSTOMER_GUID> `
    -SubscriptionId <SUB_GUID> `
    -ResourceGroupName <RG_NAME> `
    -WorkspaceName <WS_NAME> `
    -Sanitize
```

---

## Python CLI Usage (`sentinel-ops`)

### 1. Installation

```bash
# Install dependencies
pip install -r requirements.txt

# Install CLI locally
pip install -e .
```

### 2. Try the Offline Demo

```bash
python -m sentinel_ops.cli --sanitize demo
```

### 3. CLI Commands

```bash
# Full 3-pillar assessment
python -m sentinel_ops.cli assess --workspace-id <WORKSPACE_GUID> --sanitize

# Discover schemas and connectors
python -m sentinel_ops.cli schema --workspace-id <WORKSPACE_GUID>

# Compile IOC hunting queries for active tables
python -m sentinel_ops.cli ioc --workspace-id <WORKSPACE_GUID> --lookback-days 14

# Detect notification gaps
python -m sentinel_ops.cli notify --subscription-id <SUB_GUID> --resource-group <RG_NAME> --workspace-name <WS_NAME>
```

---

## Project Structure

```
Sentinel-Inventory/
├── .gitignore                      # Strict ignore for data, outputs, logs, pycache
├── .env.example                    # Clean environment configuration template
├── pyproject.toml                  # Python packaging standard
├── requirements.txt                # Azure SDK and core dependencies
├── LICENSE                         # MIT License
├── README.md                       # Public documentation
├── SECURITY.md                     # Vulnerability and PII protection policy
│
├── powershell/                     # Native PowerShell Module
│   └── SentinelOps/
│       ├── SentinelOps.psd1        # Module manifest (PowerShell 5.1 & 7+)
│       ├── SentinelOps.psm1        # Root loader
│       ├── Public/                 # Exported cmdlets (Get-SentinelSchema, etc.)
│       ├── Private/                # Internal helpers (Auth, REST, Sanitization)
│       └── Tests/                  # Automated PowerShell test runner (Run-Tests.ps1)
│
├── sentinel_ops/                   # Python Package
│   ├── config.py                   # Environment-agnostic config loader
│   ├── cli.py                      # Unified CLI entrypoint
│   ├── core/                       # Auth, resilient client, and sanitization
│   ├── schema/                     # Pillar 1: Schemas & Data Sources
│   ├── ioc/                        # Pillar 2: Threat Intelligence & IOCs
│   ├── notify/                     # Pillar 3: Notifications & Alerting
│   └── report/                     # Markdown & JSON report formatting
│
└── tests/                          # Python unit test suite
```

---

## Running Automated Tests

### PowerShell Test Suite
```powershell
powershell.exe -ExecutionPolicy Bypass -File .\powershell\SentinelOps\Tests\Run-Tests.ps1
```

### Python Test Suite
```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

---

## Research & Blueprints

This project directly implements the defensive architecture patterns and cloud SOC operational workflows published in [Code and Cypher](https://codeandcypher.com/):
- **Enterprise Blueprints:** [Enterprise Healthcare Security Architecture](https://codeandcypher.com/papers/enterprise-healthcare-security-architecture/)
- **Active Defense:** [Active Defense, Cryptography & Blue Team Integration](https://codeandcypher.com/papers/active-defense-cryptography-and-blue-team-integration/)
- **SOC Architecture Series:** [Acuity Health: Enterprise Security Architecture & Threat Hunting](https://codeandcypher.com/series/acuity-health-security-architecture/)

---

## License

This project is licensed under the [MIT License](LICENSE).

