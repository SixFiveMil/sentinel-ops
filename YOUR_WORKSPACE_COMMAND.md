# Your Workspace - Live Discovery Command

Based on the workspace you discovered earlier, here's the exact command to run live discovery:

## Your Workspace Information
- **Workspace Name:** `EMC-Sentinel-Instance`
- **Workspace ID:** `8c7037da-f73b-4545-9e9c-0cc19bd70eb8`

## Command to Run (Fill in your Azure details)

```bash
# Step 1: Authenticate
az login

# Step 2: Set your subscription
az account set --subscription "YOUR_SUBSCRIPTION_ID"

# Step 3: Get your resource group (if you don't know it)
az monitor log-analytics workspace list \
    --query "[?name=='EMC-Sentinel-Instance'].resourceGroup" \
    --output tsv

# Step 4: Run live discovery
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "8c7037da-f73b-4545-9e9c-0cc19bd70eb8" \
    --workspace-name "EMC-Sentinel-Instance" \
    --subscription-id "PASTE_YOUR_SUBSCRIPTION_ID_HERE" \
    --resource-group "PASTE_YOUR_RESOURCE_GROUP_HERE" \
    --live \
    --output-dir "./output/live-discovery" \
    --incident-lookback 30
```

## Example With Real Values

Replace the CAPITALS with your actual Azure values:

```bash
# For example:
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "8c7037da-f73b-4545-9e9c-0cc19bd70eb8" \
    --workspace-name "EMC-Sentinel-Instance" \
    --subscription-id "12345678-1234-1234-1234-123456789abc" \
    --resource-group "rg-sentinel-prod" \
    --live
```

## Expected Output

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

## Finding Your Subscription and Resource Group

If you're not sure about your subscription ID or resource group:

```bash
# List all workspaces with their details
az monitor log-analytics workspace list --output table

# Or specifically find EMC-Sentinel-Instance
az monitor log-analytics workspace show \
    --workspace-name "EMC-Sentinel-Instance" \
    --query "{id:id, resourceGroup:resourceGroup, subscriptionId:subscriptionId}" \
    --output jsonc
```

The output will show you all the details you need.

## What Happens Next

Once you run the command, it will:

1. ✅ Authenticate to your Azure subscription
2. ✅ Query your Log Analytics workspace
3. ✅ Discover all tables and their metrics
4. ✅ Retrieve all your analytics rules
5. ✅ Get your automation rules
6. ✅ Analyze 30-day incident trends
7. ✅ Map known systems and accounts
8. ✅ Generate 5 validated JSON files
9. ✅ Create a summary report

**Total time: 2-5 minutes**

## Viewing Results

```bash
# View the summary
cat output/discovery/discovery-summary.md

# View detailed data
cat output/discovery/table-quality.json | jq '.' | less
cat output/discovery/analytics-rules.json | jq '.' | less

# List all files generated
ls -lh output/discovery/
```

## Ready to Go? 🚀

Just replace the two placeholders with your Azure values and run!

For more help, see [LIVE_DISCOVERY_GUIDE.md](./LIVE_DISCOVERY_GUIDE.md)
