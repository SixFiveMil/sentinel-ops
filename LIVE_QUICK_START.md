# 🚀 Live Sentinel Discovery - Quick Start

You now have **live workspace data** support! Here's how to use it:

## ⚡ 30-Second Start

```bash
# 1. Authenticate to Azure
az login

# 2. Set your subscription  
az account set --subscription "your-subscription-id"

# 3. Run live discovery
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "8c7037da-f73b-4545-9e9c-0cc19bd70eb8" \
    --workspace-name "EMC-Sentinel-Instance" \
    --subscription-id "your-subscription-id" \
    --resource-group "your-resource-group" \
    --live
```

That's it! You'll get **5 JSON files** with real data from your workspace.

---

## 📋 What You Need

Before running live discovery, gather this info:

```bash
# Get your workspace details
az monitor log-analytics workspace list \
    --query "[].{name:name, id:id, resourceGroup:resourceGroup}"
```

| Info | Example | Where to find |
|------|---------|----------------|
| `--workspace-id` | `8c7037da-...` | Workspace → Properties → Workspace ID |
| `--workspace-name` | `EMC-Sentinel-Instance` | Resource name in Azure Portal |
| `--subscription-id` | `a1b2c3d4-...` | `az account show --query id` |
| `--resource-group` | `rg-sentinel-prod` | Workspace → Overview |

---

## 📦 What Gets Generated

Your discovery output includes:

| File | Size | Contains |
|------|------|----------|
| `table-quality.json` | 8-15 KB | Table ingestion metrics, latency, field stats |
| `analytics-rules.json` | 10-25 KB | All rules, KQL queries, entity mappings |
| `automation-inventory.json` | 3-8 KB | Automation rules & playbooks |
| `incident-baseline.json` | 2-5 KB | 30-day incident & alert metrics |
| `environment-context.json` | 5-12 KB | Known systems, approved accounts |

**All files are:** ✅ Validated JSON  ✅ Ready for agents  ✅ Schema-compliant

---

## 🔧 Installation

If you haven't already, install the Azure SDK:

```bash
pip install azure-identity azure-monitor-query azure-mgmt-loganalytics --upgrade
```

---

## 🎯 Next Steps

### Option 1: Use Sample Data (No Azure access needed)
```bash
# This works instantly, no authentication required
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "dummy-id" \
    --workspace-name "dummy-name"
```

### Option 2: Use Live Data (Real workspace data)
See [LIVE_DISCOVERY_GUIDE.md](LIVE_DISCOVERY_GUIDE.md) for detailed setup and troubleshooting.

### Option 3: Build an Agent
See [AGENT_EXAMPLES.md](AGENT_EXAMPLES.md) for 3 complete agents that consume discovery data.

---

## ⚙️ Sample Live Command

Replace the values with your workspace info:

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

---

## 📚 Documentation

- **[LIVE_DISCOVERY_GUIDE.md](LIVE_DISCOVERY_GUIDE.md)** - Complete live mode setup and troubleshooting
- **[DISCOVERY_GUIDE.md](DISCOVERY_GUIDE.md)** - How to use discovery output files
- **[AGENT_EXAMPLES.md](AGENT_EXAMPLES.md)** - 3 production-ready agents
- **[RUNBOOK.md](RUNBOOK.md)** - Full SentinelOps workflows

---

## ❓ Common Issues

**"Azure CLI credential not found"**
```bash
az login  # Authenticate first
```

**"Permission denied"**
Check you have **Log Analytics Reader** role on the workspace

**"Workspace not found"**
Verify `--workspace-name` matches exactly:
```bash
az monitor log-analytics workspace list --query "[].name"
```

**More help?** See [Troubleshooting section](LIVE_DISCOVERY_GUIDE.md#troubleshooting) in the full guide.

---

## 🎁 What's Included

✅ **live_providers.py** - 5 live data providers for Azure  
✅ **Updated orchestrator** - Handles both sample and live modes  
✅ **LIVE_DISCOVERY_GUIDE.md** - 11KB comprehensive setup guide  
✅ **Sample data fallback** - Works offline if queries fail  
✅ **Full validation** - JSON schema checks on all outputs  

---

## 🚨 Permissions Needed

Your Azure account needs these roles:
- ✅ **Log Analytics Reader** (or Contributor)  
- ✅ **Reader** on resource group  
- ✅ **Microsoft Sentinel Reader** (optional, if Sentinel is in use)

---

**Ready to run?** Start with the 30-second quick start above, or read [LIVE_DISCOVERY_GUIDE.md](LIVE_DISCOVERY_GUIDE.md) for complete details.
