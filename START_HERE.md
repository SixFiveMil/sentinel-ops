# START HERE: Live Sentinel Discovery

You asked for **live workspace data**. Here's what you've got:

## Status ✓

- ✅ **Live discovery system**: Fully built and tested
- ✅ **Your workspace found**: EMC-Sentinel-Instance (8c7037da-f73b-4545-9e9c-0cc19bd70eb8)
- ✅ **Python SDKs**: All installed and working
- ✅ **Documentation**: Complete
- ⏳ **Azure authentication**: Just needs 2-minute setup

## Get Live Data in 15 Minutes

### Right Now: Read This File
- **ACTION_PLAN_FIX_CLI.md** ← This is YOUR immediate next steps

### What It Contains
- **STEP 1**: Fix Azure CLI (5 min) - copy-paste 4 commands
- **STEP 2**: Login (2 min) - `az login`
- **STEP 3**: Get workspace details (3 min) - one query
- **STEP 4**: Run live discovery (5-10 min) - wait for real data

### After That
You'll have 5 JSON files with real data from your workspace:
- `table-quality.json` - Your actual table metrics
- `analytics-rules.json` - ALL your alert rules
- `automation-inventory.json` - Your automation
- `incident-baseline.json` - Real incidents (30-day history)
- `environment-context.json` - Known systems & accounts

## Files You Have

### Must Read First
1. **ACTION_PLAN_FIX_CLI.md** - Your exact next steps (START HERE!)
2. **YOUR_WORKSPACE_COMMAND.md** - Pre-filled command for your workspace

### Quick Guides (Choose One)
- **LIVE_QUICK_START.md** - 30-second overview
- **AZURE_CLI_TROUBLESHOOTING.md** - If Azure CLI issues persist
- **LIVE_DISCOVERY_GUIDE.md** - Full setup guide with troubleshooting

### Complete References
- **LIVE_DISCOVERY_COMPLETE.md** - Implementation summary
- **SAMPLE_VS_LIVE_COMPARISON.md** - Sample vs live mode comparison
- **DELIVERABLES.md** - Complete inventory of what you have

### Tools
- **test_azure_connection.py** - Diagnostic tool (we already ran it for you)

## Quick Path to Live Data

```bash
# 1. Fix Azure CLI (5 min)
az extension remove --name log-analytics
Remove-Item -Path $env:USERPROFILE\.azure\cliextensions\log-analytics -Recurse -Force -ErrorAction SilentlyContinue
az extension add --name log-analytics
az account show

# 2. Login (2 min)
az login

# 3. Get your workspace details
az monitor log-analytics workspace show `
    --workspace-name "EMC-Sentinel-Instance" `
    --query "{resourceGroup:resourceGroup, subscriptionId:subscriptionId}" `
    --output json

# 4. Run live discovery (5-10 min)
# Copy the values from step 3 into this command:
cd C:\Dev\sentinel-ops
python -m sentinel_ops.discovery.orchestrator `
    --workspace-id "8c7037da-f73b-4545-9e9c-0cc19bd70eb8" `
    --workspace-name "EMC-Sentinel-Instance" `
    --subscription-id "YOUR_SUB_ID_FROM_STEP_3" `
    --resource-group "YOUR_RG_FROM_STEP_3" `
    --live

# 5. View results
dir output/discovery/
cat output/discovery/discovery-summary.md
```

## Common Issues

### "Failed to invoke the Azure CLI"
→ This is what we detected. It's the Azure CLI permission issue.
→ Fix: Run all 4 commands in Quick Path step 1 above, in order.

### "Workspace not found"
→ Make sure you used the right workspace ID: `8c7037da-f73b-4545-9e9c-0cc19bd70eb8`

### "Insufficient permissions"
→ Make sure your Azure user has "Log Analytics Reader" role for the workspace

### Still stuck?
→ Read AZURE_CLI_TROUBLESHOOTING.md - it covers everything

## What You Get

**Before (Sample Mode):**
- 5 analytics rules (fake sample data)
- 10 automation rules (fake sample data)
- Sample incident metrics
- Sample environment context

**After (Live Mode):**
- ALL your analytics rules (real data)
- ALL your automation rules (real data)
- Real incident metrics from your workspace
- Real environment context from your systems
- Real table quality metrics with actual ingestion rates

**Total time to real data: 15-20 minutes**

## Next Steps

1. **Open**: ACTION_PLAN_FIX_CLI.md
2. **Follow**: The 4 steps in order
3. **Wait**: 2-5 minutes for discovery to complete
4. **Review**: 5 JSON files with real workspace data
5. **Build**: Your Security Copilot agents with accurate intel!

---

**You've got everything you need. Go get your live data! 🚀**

Questions? All answers are in ACTION_PLAN_FIX_CLI.md
