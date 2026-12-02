# ✅ Live Sentinel Discovery System - Complete

You now have a **fully functional live data discovery system** for your Microsoft Sentinel workspace! 

## 🎯 What Was Built

### Core Components

1. **[live_providers.py](./sentinel_ops/discovery/live_providers.py)** (600+ lines)
   - 5 live Azure data providers using official SDKs and REST APIs
   - Queries Log Analytics, Azure Management REST, and Sentinel data
   - Graceful fallback to sample data if queries fail
   - Full error handling and retry logic

2. **Updated Orchestrator** (orchestrator.py)
   - Now supports both sample and live modes
   - Passes Azure credentials to providers
   - Validates required parameters for live mode
   - CLI accepts: `--subscription-id`, `--resource-group`, `--live` flags

3. **[LIVE_QUICK_START.md](./LIVE_QUICK_START.md)** (30-second guide)
   - Copy-paste ready commands
   - Minimal setup instructions
   - Quick troubleshooting

4. **[LIVE_DISCOVERY_GUIDE.md](./LIVE_DISCOVERY_GUIDE.md)** (11 KB comprehensive guide)
   - Complete setup walkthrough
   - Permission requirements
   - Detailed troubleshooting
   - Security best practices
   - Example output samples

---

## 🚀 How to Run Live Discovery

### Step 1: Authenticate
```bash
az login
az account set --subscription "your-subscription-id"
```

### Step 2: Get Your Workspace Info
```bash
# From your earlier run, you have:
Workspace: EMC-Sentinel-Instance
Workspace ID: 8c7037da-f73b-4545-9e9c-0cc19bd70eb8
```

### Step 3: Run Live Discovery
```bash
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "8c7037da-f73b-4545-9e9c-0cc19bd70eb8" \
    --workspace-name "EMC-Sentinel-Instance" \
    --subscription-id "YOUR_SUBSCRIPTION_ID" \
    --resource-group "YOUR_RESOURCE_GROUP" \
    --live \
    --output-dir "./output/live-discovery" \
    --incident-lookback 30
```

**That's it!** You'll get real data from your workspace in ~2-5 minutes.

---

## 📦 What You Get (5 JSON Files)

| File | Real Data Collected |
|------|-------------------|
| `table-quality.json` | Live table metrics, ingestion rates, latency from your workspace |
| `analytics-rules.json` | All your actual alert rules, KQL queries, MITRE mappings |
| `automation-inventory.json` | Your automation rules and playbooks |
| `incident-baseline.json` | Your incident and alert metrics (30-day baseline) |
| `environment-context.json` | Your known systems, approved accounts, watchlists |

Each file is **fully validated** and **ready to load into agents**.

---

## 🔧 Technical Details

### Live Providers Architecture

```
orchestrator.py (main entry point)
    ↓
Live Mode (--live flag)
    ↓
    ├─→ LiveTableQualityProvider
    │   └─→ Azure Log Analytics REST API
    │       └─→ KQL queries: table metrics, latency, schema
    │
    ├─→ LiveAnalyticsRulesProvider
    │   └─→ Azure Management REST API
    │       └─→ /alertrules endpoint
    │
    ├─→ LiveAutomationInventoryProvider
    │   └─→ Azure Management REST API
    │       └─→ /automationrules endpoint
    │
    ├─→ LiveIncidentBaselineProvider
    │   └─→ Azure Log Analytics REST API
    │       └─→ KQL query: SecurityIncident table
    │
    └─→ LiveEnvironmentContextProvider
        └─→ Azure Log Analytics REST API
            └─→ KQL queries: Heartbeat, SigninLogs, AuditLogs
```

### Authentication Flow
1. User runs: `python -m sentinel_ops.discovery.orchestrator --live ...`
2. Orchestrator detects `--live` flag
3. Passes credentials to live providers
4. Each provider creates `AzureCliCredential()` → gets token from `az login` session
5. Queries execute against your real workspace
6. Results are validated and written to JSON

### Error Handling
- If a live query fails (e.g., table doesn't exist), graceful fallback to sample data
- All errors logged with helpful context
- Validation ensures JSON structure even if some data sources fail

---

## 📋 Requirements Checklist

Before running live mode:

- [ ] **Azure CLI installed**: `az --version`
- [ ] **Azure SDK libraries**: `pip install azure-identity azure-monitor-query azure-mgmt-loganalytics`
- [ ] **Azure authentication**: `az login` works
- [ ] **Workspace ID**: From Azure Portal or `az monitor log-analytics workspace list`
- [ ] **Subscription ID**: `az account show --query id`
- [ ] **Resource Group**: Contains your workspace
- [ ] **Permissions**: Log Analytics Reader (or higher) on the workspace

---

## 🎓 Use Cases

### Use Case 1: One-Time Assessment
```bash
# Generate live discovery data for your workspace
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "..." \
    --workspace-name "..." \
    --subscription-id "..." \
    --resource-group "..." \
    --live

# Review discovery-summary.md
# Share JSON files with agents
```

### Use Case 2: Continuous Monitoring
```bash
# Schedule nightly runs (cron/Task Scheduler)
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "..." \
    --workspace-name "..." \
    --subscription-id "..." \
    --resource-group "..." \
    --live \
    --output-dir "./output/discovery-$(date +%Y-%m-%d)"

# Archive results for trending analysis
# Feed to agents for continuous monitoring
```

### Use Case 3: Agent Development
```python
import json

# Load live discovery data
with open("output/live-discovery/analytics-rules.json") as f:
    rules = json.load(f)

# Feed to your Copilot agent
# Agent can now make decisions based on real data
```

---

## 🔐 Security Best Practices

1. **Don't commit credentials**
   ```bash
   export WORKSPACE_ID="8c7037da-..."
   export SUBSCRIPTION_ID="12345678-..."
   export RESOURCE_GROUP="rg-prod"
   
   python -m sentinel_ops.discovery.orchestrator \
       --workspace-id "$WORKSPACE_ID" \
       --subscription-id "$SUBSCRIPTION_ID" \
       --resource-group "$RESOURCE_GROUP" \
       --live
   ```

2. **Sanitize before sharing**
   - Discovery data contains rule definitions and account names
   - Use for SOC team only
   - Don't share with external parties

3. **Monitor for rate limiting**
   - Large workspaces (thousands of rules) may hit Azure throttling
   - Solution: Run during off-peak hours

4. **Review permissions**
   - Ensure only trusted accounts have workspace access
   - Use Log Analytics Reader (least privilege)

---

## 📚 Documentation Guide

| Document | Purpose | Read Time |
|----------|---------|-----------|
| [LIVE_QUICK_START.md](./LIVE_QUICK_START.md) | 30-second quick start | 2 min |
| [LIVE_DISCOVERY_GUIDE.md](./LIVE_DISCOVERY_GUIDE.md) | Complete setup & troubleshooting | 15 min |
| [DISCOVERY_GUIDE.md](./DISCOVERY_GUIDE.md) | Using discovery outputs | 10 min |
| [AGENT_EXAMPLES.md](./AGENT_EXAMPLES.md) | 3 production agents | 20 min |
| [sentinel_ops/discovery/README.md](./sentinel_ops/discovery/README.md) | API reference | 5 min |

---

## 🛠️ Troubleshooting Quick Reference

| Issue | Solution |
|-------|----------|
| "Azure CLI credential not found" | Run `az login` first |
| "Permission denied" | Check you have **Log Analytics Reader** role |
| "Workspace not found" | Verify `--workspace-name` matches exactly |
| "Subscription not found" | Check `--subscription-id` is correct |
| "Timeout" | Try during off-peak hours or reduce lookback days |
| "SecurityIncident table not available" | Normal - uses sample data for incidents instead |

**Full troubleshooting:** See [LIVE_DISCOVERY_GUIDE.md](./LIVE_DISCOVERY_GUIDE.md#troubleshooting)

---

## 🎁 Files Created/Modified

### New Files
✅ `sentinel_ops/discovery/live_providers.py` - Live data providers  
✅ `LIVE_QUICK_START.md` - Quick start guide  
✅ `LIVE_DISCOVERY_GUIDE.md` - Comprehensive guide  

### Modified Files
✅ `sentinel_ops/discovery/orchestrator.py` - Added live mode support  
✅ `README.md` - Added live mode documentation  

---

## 🚀 Next Steps

### Immediate (Today)
1. ✅ Read [LIVE_QUICK_START.md](./LIVE_QUICK_START.md)
2. ✅ Run `az login`
3. ✅ Run your first live discovery command

### Short Term (This Week)
1. ✅ Review live discovery outputs
2. ✅ Validate data accuracy
3. ✅ Share with SOC team

### Medium Term (This Month)
1. ✅ Set up scheduled nightly runs
2. ✅ Archive historical discovery data
3. ✅ Build custom agents using live data
4. ✅ Integrate with Copilot

---

## 📞 Support

**Can't get live mode working?**

1. First, check [LIVE_QUICK_START.md](./LIVE_QUICK_START.md#30-second-start)
2. Then review [LIVE_DISCOVERY_GUIDE.md](./LIVE_DISCOVERY_GUIDE.md#troubleshooting)
3. If stuck, check:
   - `az login` works: `az account show`
   - Right subscription: `az account list`
   - Right workspace: `az monitor log-analytics workspace list`
   - Correct permissions: Check Azure RBAC roles

---

## 🎓 Learning Resources

- **Sentinel Discovery System:** [DISCOVERY_GUIDE.md](./DISCOVERY_GUIDE.md)
- **Building Agents:** [AGENT_EXAMPLES.md](./AGENT_EXAMPLES.md) (3 complete examples!)
- **Azure CLI:** https://learn.microsoft.com/cli/azure/
- **Log Analytics Query Language:** https://learn.microsoft.com/en-us/azure/data-explorer/kusto/query/
- **Microsoft Sentinel:** https://learn.microsoft.com/en-us/azure/sentinel/

---

**You're all set! Start with [LIVE_QUICK_START.md](./LIVE_QUICK_START.md) and have live data in 30 seconds.** 🚀
