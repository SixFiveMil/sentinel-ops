# Microsoft Sentinel Operationalization Runbook

A standardized operational workflow to assess Sentinel schemas, generate IOC hunting queries, evaluate alert notification coverage, and build rule enablement plans.

---

## Prerequisites

- **Python 3.9+**
- **Azure Permissions:** Reader / Microsoft Sentinel Reader on the target Log Analytics Workspace and Resource Group.
- **Authentication:** Sign in via `az login` or configure Service Principal credentials in `.env` (refer to `.env.example`).
- **Secure Secret Handling (PowerShell):**
  ```powershell
  Install-Module Microsoft.PowerShell.SecretManagement -Scope CurrentUser
  Install-Module Microsoft.PowerShell.SecretStore -Scope CurrentUser
  Register-SecretVault -Name LocalVault -ModuleName Microsoft.PowerShell.SecretStore -DefaultVault
  Set-Secret -Name GitHubToken -Secret "<TOKEN>"
  $token = Get-Secret -Name GitHubToken -AsPlainText
  ```

---

## Workflow 1: End-to-End Operational Assessment (`sentinel-ops`)

Runs all three operational pillars:
1. **Schema & Data Sources:** Discovers active ingesting tables and maps them to data connectors.
2. **Threat Intelligence & IOCs:** Extracts active indicators and compiles targeted KQL hunting queries for tables active in the workspace.
3. **Notification & Alert Gaps:** Detects unmonitored data sources, unactioned incidents, and missing playbooks.

### Command

```powershell
python -m sentinel_ops.cli assess `
  --subscription-id <SUBSCRIPTION_ID> `
  --resource-group <RESOURCE_GROUP> `
  --workspace-name <WORKSPACE_NAME> `
  --sanitize
```

*Output:* Markdown executive report and sanitized JSON artifact saved to `output/` (strictly excluded from Git).

---

## Workflow 2: Targeted Pillar Workflows

### 1) Schema & Connector Assessment Only

```powershell
python -m sentinel_ops.cli schema --workspace-id <WORKSPACE_CUSTOMER_ID>
```

### 2) Threat Intelligence IOC Hunting Query Generation

```powershell
python -m sentinel_ops.cli ioc --workspace-id <WORKSPACE_CUSTOMER_ID> --lookback-days 14
```

### 3) Notification & Alert Gap Analysis Only

```powershell
python -m sentinel_ops.cli notify `
  --subscription-id <SUBSCRIPTION_ID> `
  --resource-group <RESOURCE_GROUP> `
  --workspace-name <WORKSPACE_NAME>
```

---

## Workflow 3: Analytics Rule Enablement Planning (Legacy Generator)

To generate a prioritized enablement plan matching available Content Hub rule templates against active connectors:

```powershell
python generate_enablement_plan.py `
  --assessment results\assessment_<WS>.json `
  --limit 10 `
  --out-csv results\enablement_plan.csv
```

---

## Operational Cadence & Best Practices

1. **Monthly Assessment:** Re-run `sentinel-ops assess --sanitize` to evaluate schema shifts, ingestion changes, and rule coverage.
2. **Batch Rule Enablement:** Enable 5 to 10 rules per sprint. Focus on High severity and top MITRE tactics (`InitialAccess`, `Execution`, `CredentialAccess`, `DefenseEvasion`).
3. **Notification Hygiene:** Ensure every alert rule configured to create incidents is routed to a monitored notification channel (Teams, Slack, email, or ServiceNow).
