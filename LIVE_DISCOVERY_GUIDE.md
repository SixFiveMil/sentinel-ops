# Live Workspace Discovery Guide

This guide explains how to run the Sentinel discovery orchestrator in **live mode** to query your actual Microsoft Sentinel workspace instead of using sample data.

## Prerequisites

### 1. Azure CLI Installation
Install the Azure CLI from: https://learn.microsoft.com/en-us/cli/azure/install-azure-cli

Verify installation:
```bash
az --version
```

### 2. Required Python Libraries
The live providers require additional Azure SDK libraries:

```bash
pip install azure-identity azure-monitor-query azure-mgmt-loganalytics --upgrade
```

### 3. Azure Authentication
You must be authenticated to Azure. Use one of these methods:

#### Option A: Interactive Login (Recommended)
```bash
az login
```

This opens a browser for you to authenticate. If you have multiple subscriptions, set the active one:

```bash
az account set --subscription "<SUBSCRIPTION_ID>"
```

#### Option B: Device Code Flow (For restricted networks)
```bash
az login --use-device-code
```

#### Option C: Service Principal (For automation)
```bash
az login --service-principal -u <CLIENT_ID> -p <CLIENT_SECRET> --tenant <TENANT_ID>
```

### 4. Gather Workspace Information
You need four pieces of information about your Sentinel workspace:

```bash
# List all workspaces in your subscription
az monitor log-analytics workspace list --query "[].{name:name, resourceGroup:resourceGroup, subscriptionId:id}" --output table

# Or get details for a specific workspace
az monitor log-analytics workspace show \
    --resource-group "<RESOURCE_GROUP>" \
    --workspace-name "<WORKSPACE_NAME>" \
    --query "{id:id, name:name, customerId:customerId}"
```

**You need:**
- `--workspace-id`: Your workspace GUID (also called Customer ID)
- `--workspace-name`: Your workspace name
- `--subscription-id`: Your Azure subscription ID
- `--resource-group`: Resource group containing the workspace

## Running Live Discovery

### Basic Command
```bash
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "8c7037da-f73b-4545-9e9c-0cc19bd70eb8" \
    --workspace-name "EMC-Sentinel-Instance" \
    --subscription-id "00000000-0000-0000-0000-000000000000" \
    --resource-group "rg-sentinel-prod" \
    --live \
    --output-dir "./output/discovery" \
    --incident-lookback 30
```

### Full Example With Real Values
```bash
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "12345678-1234-1234-1234-123456789abc" \
    --workspace-name "my-sentinel-workspace" \
    --subscription-id "87654321-4321-4321-4321-cba987654321" \
    --resource-group "my-resource-group" \
    --live \
    --output-dir "./output/live-discovery" \
    --incident-lookback 30
```

## Command-Line Options

| Option | Required | Description | Example |
|--------|----------|-------------|---------|
| `--workspace-id` | Yes | Log Analytics workspace ID (GUID) | `8c7037da-f73b-4545-9e9c-0cc19bd70eb8` |
| `--workspace-name` | Yes | Workspace name | `EMC-Sentinel-Instance` |
| `--subscription-id` | With `--live` | Azure subscription ID | `00000000-0000-0000-0000-000000000000` |
| `--resource-group` | With `--live` | Resource group name | `rg-sentinel-prod` |
| `--live` | No | Enable live mode (queries real workspace) | (flag only) |
| `--output-dir` | No | Output directory (default: `discovery/output`) | `./output/live-discovery` |
| `--incident-lookback` | No | Days for incident analysis (30/60/90, default: 30) | `--incident-lookback 60` |

## What Gets Discovered

When you run in live mode, the discovery orchestrator queries your workspace for:

### 1. Table Quality (`table-quality.json`)
- 24-hour, 7-day, and 30-day record counts for each table
- Ingestion latency percentiles (p50, p95, p99)
- Field population statistics
- Schema changes
- Sample rows (sanitized)

**Data queried:** `{table_name} | summarize...` for each table in your workspace

### 2. Analytics Rules (`analytics-rules.json`)
- All scheduled alert rules
- KQL queries for each rule
- Entity mappings (Account, Host, IP, etc.)
- MITRE ATT&CK mappings
- Dependencies and automation associations
- Alert and incident counts (30d/90d)

**Data queried:** Azure Management REST API → `alertrules` endpoint

### 3. Automation Rules (`automation-inventory.json`)
- All automation rules configured
- Trigger conditions and actions
- Associated playbooks
- Enabled/disabled status
- Execution order

**Data queried:** Azure Management REST API → `automationrules` endpoint

### 4. Incident Baseline (`incident-baseline.json`)
- Total incidents (30d, 90d)
- Severity breakdown
- Average time to close
- Closed vs. active counts
- Alert-to-incident mapping

**Data queried:** `SecurityIncident | summarize...` from your workspace

### 5. Environment Context (`environment-context.json`)
- Known systems (from Heartbeat table)
- Approved accounts (from SigninLogs, AuditLogs)
- Maintenance windows
- Watchlists
- Data sources

**Data queried:** `Heartbeat`, `SigninLogs`, `AuditLogs`, custom tables

## Expected Output

The discovery generates 5 JSON files in `--output-dir`:

```
output/live-discovery/
├── table-quality.json              # 9-15 KB
├── analytics-rules.json            # 8-20 KB (varies with rule count)
├── automation-inventory.json       # 2-8 KB
├── incident-baseline.json          # 2-5 KB
├── environment-context.json        # 3-10 KB
└── discovery-summary.md            # Summary report
```

Each JSON file is fully validated and ready to load into your agents.

## Example Output Summary

```
======================================================================
Sentinel Discovery Orchestrator
Workspace: EMC-Sentinel-Instance (8c7037da-f73b-4545-9e9c-0cc19bd70eb8)
Output Directory: output/discovery
======================================================================

1. Collecting table quality metrics...
   [OK] Table quality: 23 tables profiled
2. Collecting analytics rules...
   [OK] Analytics rules: 15 discovered (14 enabled)
3. Collecting automation rules and playbooks...
   [OK] Automation: 5 rules, 3 playbooks
4. Collecting incident baseline (30d)...
   [OK] Incidents: 487 incidents, 3,124 alerts
5. Collecting environment context...
   [OK] Environment: 47 systems, 234 approved accounts

6. Validating output files...
   [OK] All files validated successfully

======================================================================
Discovery Complete
======================================================================
Files generated: 5
  • table_quality: table-quality.json
  • analytics_rules: analytics-rules.json
  • automation_inventory: automation-inventory.json
  • incident_baseline: incident-baseline.json
  • environment_context: environment-context.json

Summary report: output/discovery/discovery-summary.md
```

## Troubleshooting

### "Azure CLI credential not found"
**Cause:** You're not authenticated to Azure.

**Solution:**
```bash
az login
az account show  # Verify authentication
```

### "Permission denied" on extension metadata
**Cause:** Azure CLI has permission issues on Windows.

**Solution:**
```bash
# Clear Azure CLI cache
rm -r ~/.azure/cliextensions

# Re-authenticate
az login
```

### "SecurityInsight table not available"
**Cause:** Your workspace doesn't have the `SecurityIncident` table (custom table, may require Sentinel premium tier).

**Solution:** This is a warning, not an error. The orchestrator will use sample data for this module and continue.

### "Subscription not found"
**Cause:** Incorrect subscription ID.

**Solution:**
```bash
az account list --query "[].{name:name, subscriptionId:id}" --output table
```

### "Workspace not found in resource group"
**Cause:** Workspace name or resource group is incorrect.

**Solution:**
```bash
az monitor log-analytics workspace list \
    --resource-group "<RESOURCE_GROUP>" \
    --query "[].name"
```

### "403 Forbidden"
**Cause:** Your account doesn't have permissions to the workspace.

**Required roles:**
- **Log Analytics Reader** (or higher) on the Log Analytics workspace
- **Reader** on the resource group

### Timeout or slow queries
**Cause:** Large workspace with many tables or high ingestion volume.

**Solution:**
- Run during off-peak hours
- Start with `--incident-lookback 30` (default)
- Queries should complete in 5-10 minutes

## Next Steps After Discovery

Once you have live discovery data:

1. **Load into agents:**
   ```python
   import json
   with open("output/live-discovery/table-quality.json") as f:
       table_metrics = json.load(f)
   # Feed to your Copilot agents
   ```

2. **Schedule nightly runs:**
   ```bash
   # Create a cron job or scheduled task
   # Windows Task Scheduler / cron on Linux/macOS
   ```

3. **Archive historical data:**
   - Keep timestamped copies for trending analysis
   - Compare discovery runs week-over-week

4. **Use in agent development:**
   - See [AGENT_EXAMPLES.md](AGENT_EXAMPLES.md) for how agents consume discovery data
   - Build agents that act on the live discovery output

## Permissions Checklist

Ensure your Azure account has these roles:

- [ ] **Microsoft Sentinel Reader** (or Contributor) on the workspace
- [ ] **Log Analytics Reader** (or Contributor) on the workspace
- [ ] **Reader** on the resource group
- [ ] (Optional) **Logic App Contributor** if accessing playbook definitions

If you lack these permissions, ask your Azure admin to assign them:

```bash
# Example: Grant permissions to a user
az role assignment create \
    --assignee "user@contoso.com" \
    --role "Microsoft Sentinel Reader" \
    --scope "/subscriptions/{subscriptionId}/resourcegroups/{resourceGroup}/providers/microsoft.operationalinsights/workspaces/{workspaceName}"
```

## Security Best Practices

- **Never commit workspace IDs or subscription IDs to version control.** Use environment variables:
  ```bash
  export WORKSPACE_ID="your-workspace-id"
  export SUBSCRIPTION_ID="your-sub-id"
  
  python -m sentinel_ops.discovery.orchestrator \
      --workspace-id "$WORKSPACE_ID" \
      --subscription-id "$SUBSCRIPTION_ID" ...
  ```

- **Rotate service principal secrets regularly** if using automated runs.

- **Monitor discovery runs** for unusual patterns (e.g., unexpected rate limiting).

- **Sanitize output before sharing** with non-SOC teams. Discovery data contains rule definitions, automation patterns, and potentially sensitive system/account names.

## See Also

- [DISCOVERY_GUIDE.md](DISCOVERY_GUIDE.md) - Using discovery output
- [AGENT_EXAMPLES.md](AGENT_EXAMPLES.md) - Building agents with discovery data
- [Azure CLI Documentation](https://learn.microsoft.com/en-us/cli/azure/)
- [Log Analytics Query Language](https://learn.microsoft.com/en-us/azure/data-explorer/kusto/query/)
