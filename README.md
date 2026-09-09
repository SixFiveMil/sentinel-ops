# Sentinel Operations Toolkit (`sentinel-ops`)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![Zero-PII Guarded](https://img.shields.io/badge/Security-Zero--PII-green.svg)](#privacy--zero-pii-guarantee)

A modular, environment-agnostic open-source toolkit designed to operationalize security telemetry inside **Microsoft Sentinel**.

---

## The Three Operational Pillars

```
                     ┌─────────────────────────────────────────┐
                     │          sentinel-ops Toolkit           │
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

## Privacy & Zero-PII Guarantee

`sentinel-ops` is engineered for public collaboration and security auditing:
1. **No Live Data Dumps:** The tool strictly inspects schemas and metadata. It never executes `take 10` or saves raw user logs.
2. **Deterministic Sanitization:** With the `--sanitize` flag, all Azure Subscription IDs, Tenant IDs, Workspace IDs, and emails are aliased into safe synthetic identifiers (e.g., `SUB-001`, `WORKSPACE-001`).
3. **Strict Git Safeguards:** All output directories (`output/`, `results/`), logs, and environment configurations are excluded via `.gitignore`.

---

## Quick Start

### 1. Installation

Clone the repository and install dependencies:

```bash
git clone https://github.com/SixFiveMil/Sentinel-Inventory.git
cd Sentinel-Inventory

# Optional: create a virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install requirements
pip install -r requirements.txt

# Install sentinel-ops CLI locally
pip install -e .
```

### 2. Try the Offline Demo (No Cloud Credentials Required)

Test the toolkit immediately with simulated enterprise Sentinel telemetry:

```bash
python -m sentinel_ops.cli --sanitize demo
```

This generates a complete, sanitized operationalization report in `output/` with KQL hunting queries and gap analysis.

---

## Configuration & Authentication

`sentinel-ops` supports multiple Azure authentication methods in priority order:
1. **Service Principal:** Set `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, and `AZURE_CLIENT_SECRET`.
2. **Azure CLI:** Run `az login` (recommended for interactive development).
3. **Interactive Browser Login:** Automatic fallback if running in an interactive terminal.
4. **DefaultAzureCredential:** Supports Managed Identity and VS Code credentials.

Copy the environment template:
```bash
cp .env.example .env
```

---

## CLI Usage Guide

### Full Operational Assessment (All 3 Pillars)

```bash
# Using Workspace Customer ID
python -m sentinel_ops.cli assess --workspace-id <WORKSPACE_GUID> --sanitize

# Using Subscription, Resource Group, and Workspace Name
python -m sentinel_ops.cli assess \
  --subscription-id <SUB_GUID> \
  --resource-group <RG_NAME> \
  --workspace-name <WS_NAME> \
  --sanitize
```

### Pillar 1: Schema & Data Source Discovery

```bash
# Discover all workspaces under a subscription
python -m sentinel_ops.cli schema --subscription-id <SUB_GUID> --discover

# Assess schemas and connectors for a specific workspace
python -m sentinel_ops.cli schema --workspace-id <WORKSPACE_GUID>
```

### Pillar 2: Threat Intelligence IOC Hunting

```bash
# Generate targeted KQL hunting queries matched to active tables (14-day window)
python -m sentinel_ops.cli ioc --workspace-id <WORKSPACE_GUID> --lookback-days 14
```

### Pillar 3: Notification & Alert Gap Analysis

```bash
# Identify unmonitored tables and missing notification playbooks
python -m sentinel_ops.cli notify \
  --subscription-id <SUB_GUID> \
  --resource-group <RG_NAME> \
  --workspace-name <WS_NAME>
```

---

## Project Structure

```
Sentinel-Inventory/
├── .gitignore                      # Strict ignore for data, outputs, logs, pycache
├── .env.example                    # Clean environment configuration template
├── pyproject.toml                  # Modern packaging standard
├── requirements.txt                # Azure SDK and core dependencies
├── LICENSE                         # MIT License
├── README.md                       # Public documentation
├── SECURITY.md                     # Vulnerability and PII protection policy
│
├── sentinel_ops/                   # Core Python package
│   ├── config.py                   # Environment-agnostic config loader
│   ├── cli.py                      # Unified CLI entrypoint
│   │
│   ├── core/                       # Foundational services
│   │   ├── auth.py                 # Resilient multi-method Azure authentication
│   │   ├── client.py               # REST and LogsQuery wrapper with exponential backoff
│   │   └── sanitization.py         # Deterministic PII & cloud ID masker
│   │
│   ├── schema/                     # Pillar 1: Schema & Data Sources
│   │   ├── collector.py            # Active table discovery and getschema extraction
│   │   ├── connector_catalog.py    # Mapping of tables to Sentinel connectors
│   │   └── assessor.py             # Domain coverage & ingestion evaluation
│   │
│   ├── ioc/                        # Pillar 2: Threat Intelligence & IOCs
│   │   ├── models.py               # Strongly-typed IOC data models & mappings
│   │   ├── collector.py            # TI table metadata and indicator distribution
│   │   ├── analyzer.py             # Freshness and confidence scoring
│   │   └── hunter.py               # Dynamic cross-telemetry KQL query generator
│   │
│   ├── notify/                     # Pillar 3: Notifications & Alerting
│   │   ├── collector.py            # Alert rules and automation rules fetcher
│   │   ├── gap_analyzer.py         # Unmonitored source and playbook gap detection
│   │   └── recommender.py          # Actionable notification playbook recommender
│   │
│   └── report/                     # Reporting & Exporting
│       └── generator.py            # Formats Markdown and sanitized JSON reports
│
└── tests/                          # Comprehensive unit tests
    ├── test_sanitization.py
    ├── test_schema.py
    ├── test_ioc.py
    └── test_notify.py
```

---

## Running Unit Tests

Run the test suite without requiring Azure credentials:

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

---

## License

This project is licensed under the [MIT License](LICENSE).
