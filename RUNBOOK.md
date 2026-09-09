# Microsoft Sentinel Operationalization Runbook

A production-ready guide for Security Operations (SOC), Cloud Security Engineers, and Detection Engineers to assess Microsoft Sentinel workspaces, operationalize Threat Intelligence (IOCs), eliminate detection blindspots, and audit notification coverage in enterprise environments.

---

## 1. Prerequisites & Access Requirements

### Azure RBAC Roles
To assess a Microsoft Sentinel workspace, your account or Service Principal requires:
* **Microsoft Sentinel Reader** (or *Microsoft Sentinel Contributor* if later configuring playbooks).
* **Reader** (or *Log Analytics Reader*) on the target Log Analytics workspace and its parent Resource Group.

### Authentication Options in Enterprise Environments

#### Option A: Corporate Workstation (Interactive with MFA / PIM)
If your organization uses Privileged Identity Management (PIM) or Multi-Factor Authentication (MFA):

**Using PowerShell (`SentinelOps`):**
```powershell
# 1. Sign in to Azure (handles MFA and PIM-activated roles)
Connect-AzAccount

# 2. If your account has access to multiple tenants/subscriptions, set context:
Set-AzContext -SubscriptionId "<YOUR_SUBSCRIPTION_ID>"
```

**Using Azure CLI / Python (`sentinel-ops`):**
```bash
az login
az account set --subscription "<YOUR_SUBSCRIPTION_ID>"
```

#### Option B: Azure Cloud Shell (Zero Installation)
1. Open [portal.azure.com](https://portal.azure.com) and launch **Azure Cloud Shell** (PowerShell).
2. Clone and import the module directly:
   ```powershell
   git clone https://github.com/SixFiveMil/Sentinel-Inventory.git
   cd Sentinel-Inventory
   Import-Module .\powershell\SentinelOps\SentinelOps.psd1 -Force
   ```
   *(Authentication is inherited automatically from your Portal session).*

#### Option C: Automated Pipeline / Service Principal (Non-Interactive)
For automated CI/CD audits, Azure Automation, or scheduled task runners:
1. Configure credentials in your environment or `.env` file (copy from `.env.example`):
   ```ini
   AZURE_TENANT_ID=00000000-0000-0000-0000-000000000000
   AZURE_CLIENT_ID=00000000-0000-0000-0000-000000000000
   AZURE_CLIENT_SECRET=your-service-principal-secret
   ```

---

## 2. Locating Your Target Workspace Identifiers

If you do not know your Workspace Customer ID (GUID), Resource Group, or Subscription ID:

### Via PowerShell
```powershell
Get-AzOperationalInsightsWorkspace | Format-Table Name, ResourceGroupName, CustomerId, Location
```
*Note down:*
* **Workspace Name:** (e.g., `sec-ops-workspace-prod`)
* **Resource Group:** (e.g., `rg-sentinel-prod`)
* **Customer ID (GUID):** (e.g., `12345678-1234-1234-1234-123456789abc`)
* **Subscription ID (GUID):** Can be retrieved via `(Get-AzContext).Subscription.Id`

---

## 3. End-to-End Operational Assessment (The Quick Run)

To run the complete 3-pillar assessment (Schema Discovery, IOC Hunting Compilation, and Notification Gap Analysis) and output an executive report:

### In PowerShell:
```powershell
Import-Module .\powershell\SentinelOps\SentinelOps.psd1 -Force

# Option 1 (Recommended): Pass WorkspaceId (auto-resolves Subscription and Resource Group)
$report = Invoke-SentinelOpsAssessment -WorkspaceId "<WORKSPACE_CUSTOMER_ID_OR_NAME>" -Sanitize

# Option 2: Provide full ARM hierarchy explicitly
$report = Invoke-SentinelOpsAssessment `
    -WorkspaceId "<WORKSPACE_CUSTOMER_ID>" `
    -SubscriptionId "<SUBSCRIPTION_ID>" `
    -ResourceGroupName "<RESOURCE_GROUP>" `
    -WorkspaceName "<WORKSPACE_NAME>" `
    -Sanitize

# Option 3: Auto-detect workspace in current Azure context
$report = Invoke-SentinelOpsAssessment -Sanitize
```

### In Python CLI:
```bash
python -m sentinel_ops.cli assess \
    --subscription-id "<SUBSCRIPTION_ID>" \
    --resource-group "<RESOURCE_GROUP>" \
    --workspace-name "<WORKSPACE_NAME>" \
    --sanitize
```

*Reports are automatically saved to `output/` in both Markdown and structured JSON.*

---

## 4. Step-by-Step Deep Dive Workflows

### Workflow 1: Schema Discovery & Ingestion Health (Pillar 1)

**Goal:** Identify which tables are ingesting data, their volume over the past 7 days, connector mappings, and domain visibility.

```powershell
# 1. Discover all tables and schemas (zero raw rows or PII dumped)
$tables = Get-SentinelSchema -WorkspaceId "<WORKSPACE_CUSTOMER_ID>"

# 2. View active tables sorted by 7-day ingestion volume in Out-GridView
$tables | Where-Object { $_.IngestionMB7d -gt 0 } | Out-GridView -Title "Active Ingesting Tables"

# 3. Export full table inventory to CSV for documentation
$tables | Export-Csv -Path "output\workspace_tables_inventory.csv" -NoTypeInformation
```

**Key Health Checks:**
* Check `HasTimeGenerated`: Any custom table (`*_CL`) lacking `TimeGenerated` cannot be used in standard time-windowed scheduled alert rules.
* Check domain coverage: Does your workspace ingest telemetry from all four critical security domains (**Identity**, **Endpoint**, **Network**, **Cloud**)?

---

### Workflow 2: Threat Intelligence & IOC Operationalization (Pillar 2)

**Goal:** Understand the threat intelligence loaded into Sentinel, audit indicator freshness, and generate targeted KQL hunting queries that execute **only** against tables that actually exist in your workspace.

#### Step 2A: Audit Indicator Posture
```powershell
$tiPosture = Get-SentinelIOCPosture -WorkspaceId "<WORKSPACE_CUSTOMER_ID>"

# Review indicator counts by type (IPv4, Domains, URLs, Hashes)
$tiPosture.ByType

# Review active vs. expired ratios
Write-Host "Active: $($tiPosture.ActiveIndicators) | Expired: $($tiPosture.ExpiredIndicators) | High Confidence: $($tiPosture.HighConfidenceCount)"
```

#### Step 2B: Generate Cross-Telemetry Hunting Queries
Pipe the discovered tables from Workflow 1 directly into the query generator:

```powershell
$huntingQueries = $tables | New-SentinelIOCHuntingQuery -LookbackDays 14

# Display queries in Out-GridView or inspect specific targets
$huntingQueries | Select-Object IOCType, Table, TargetColumn, Description | Format-Table -AutoSize
```

#### Step 2C: Executing Queries in Sentinel
1. Open the **Microsoft Sentinel** blade in the Azure Portal.
2. Navigate to **Logs** or **Hunting**.
3. Select a generated query from `$huntingQueries` (e.g., matching IPv4 IOCs against `CommonSecurityLog.DestinationIP` or `SigninLogs.IPAddress`).
4. Paste and execute. Because the query was compiled specifically for your workspace's ingesting tables, it runs without schema errors.

---

### Workflow 3: Notification & Alert Gap Analysis (Pillar 3)

**Goal:** Discover detection blindspots (tables ingesting gigabytes of data without any analytics rules) and unactioned alerts (incidents created with no notification playbooks).

```powershell
$gaps = Get-SentinelNotificationGap `
    -Tables $tables `
    -SubscriptionId "<SUBSCRIPTION_ID>" `
    -ResourceGroupName "<RESOURCE_GROUP>" `
    -WorkspaceName "<WORKSPACE_NAME>"

# 1. Review high-priority operational findings
$gaps.HighPriorityGaps | ForEach-Object { Write-Warning $_ }

# 2. View unmonitored data sources (active data, zero detection rules)
$gaps.UnmonitoredSources | Format-Table TableName, Domain, IngestionMB7d, Risk -AutoSize

# 3. Check if incidents trigger notifications
if ($gaps.UnactionedIncidentsWarning) {
    Write-Host "ACTION REQUIRED: Incidents are created, but no Logic App playbooks (email/Teams/ITSM) are attached!" -ForegroundColor Red
}
```

---

## 5. Executive Reporting & Sanitization

When reporting to CISOs, compliance auditors, or external security consultants, you must protect internal IP addresses, subscription GUIDs, and analyst email addresses.

### Using the `-Sanitize` Flag
```powershell
# Produces a report where:
# - Subscription ID -> SUB-001
# - Workspace ID    -> WORKSPACE-001
# - Analyst emails  -> jo***@contoso.com
Invoke-SentinelOpsAssessment -WorkspaceId "<WORKSPACE_CUSTOMER_ID>" -SubscriptionId "<SUB_ID>" -ResourceGroupName "<RG>" -WorkspaceName "<WS>" -Sanitize
```

The output report contains:
1. **Executive Dashboard:** Total tables, active vs. dormant, 7-day ingestion volume (MB), IOC counts, active alert rules, and playbook counts.
2. **Domain Coverage Table:** Breakdown by Identity, Endpoint, Network, Cloud, SecOps.
3. **Table Inventory:** Ingestion volumes and schema health.
4. **Compiled KQL Hunting Queries:** Ready-to-use KQL code blocks.
5. **Notification Gap Analysis:** Unmonitored data sources and unactioned incident warnings.
6. **Remediation Action Plan:** Prescriptive playbooks and Content Hub rule templates.

---

## 6. Enterprise SOC Cadence Checklist

| Frequency | Action | Tool Command |
| :--- | :--- | :--- |
| **Weekly** | Hunt for high-confidence IOCs across active telemetry. | `$tables \| New-SentinelIOCHuntingQuery -LookbackDays 7` |
| **Monthly** | Run full operational assessment to identify new data sources and detection blindspots. | `Invoke-SentinelOpsAssessment -Sanitize` |
| **Monthly** | Audit unmonitored high-ingestion tables and enable corresponding Content Hub rules. | `$gaps.UnmonitoredSources` |
| **Quarterly** | Purge expired threat intelligence indicators and verify playbook webhook endpoints. | `Get-SentinelIOCPosture` |

---

## 7. Compliance & Security Assurance for GRC Teams

If your Governance, Risk, and Compliance (GRC) or Security Architecture team requests an audit of this tool before deployment, provide the following assurances:

1. **Read-Only Scope:** The tool operates purely in reader mode (`GET` operations on ARM REST and KQL metadata). It makes zero modifications to alert rules, workspaces, or policies.
2. **Zero Telemetry Extraction:** The tool inspects schemas using KQL `getschema` and aggregated stats from the `Usage` table. It **never** executes `take 10`, `project-away`, or saves raw log records containing usernames, passwords, or customer payloads.
3. **No External Egress:** All API calls are made directly to official Microsoft Azure endpoints (`management.azure.com`, `api.loganalytics.io`). No telemetry or analytics are transmitted to third-party servers.
4. **Deterministic Anonymization:** The `-Sanitize` engine masks all Azure GUIDs and emails locally before reports are saved to disk.

---

## 8. Troubleshooting & Common Scenarios

### Issue: `HTTP 429 Too Many Requests` (Throttling)
* **Cause:** Azure Resource Manager (ARM) rate-limiting when querying workspaces with hundreds of custom tables.
* **Resolution:** Both the PowerShell module (`Invoke-SentinelRest`) and Python client (`RestClient`) feature built-in exponential backoff and jitter. If running manually, allow the retry loop to complete (up to 4 attempts).

### Issue: Corporate SSL/TLS Inspection Proxies (Zscaler / Netskope / Palo Alto)
* **In Python:** Install `pip-system-certs` so Python honors Windows Certificate Store roots:
  ```bash
  pip install pip-system-certs
  ```
* **In PowerShell:** Windows PowerShell natively utilizes the Windows Certificate Store (`schannel`), so corporate root CA certificates are trusted automatically.

### Issue: PIM Activation Not Reflected
* If you activated your role in PIM after opening PowerShell, refresh your Azure access token:
  ```powershell
  Clear-AzContext
  Connect-AzAccount
  ```
