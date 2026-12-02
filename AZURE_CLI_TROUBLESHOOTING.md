# Azure CLI Troubleshooting Guide

## Issue: Permission Denied on CLI Extensions

You may see this error:
```
ERROR: [Errno 13] Permission denied: 'C:\Users\54395\.azure\cliextensions\log-analytics\azext_loganalytics\azext_metadata.json'
```

This is a **known Azure CLI issue** - typically caused by:
- Corrupted extension cache
- Permission issues on extension files
- Outdated extensions

## Quick Fix (Recommended)

### Option 1: Clear and Reinstall Extensions (5 minutes)

```powershell
# 1. Remove the corrupted extension
az extension remove --name log-analytics

# 2. Reinstall
az extension add --name log-analytics

# 3. Verify
az version
```

### Option 2: Clear CLI Cache (10 minutes)

```powershell
# 1. Stop all Azure CLI processes (PowerShell/cmd)
Get-Process az* -ErrorAction SilentlyContinue | Stop-Process -Force

# 2. Clear the cache directory
Remove-Item -Path "$env:USERPROFILE\.azure" -Recurse -Force -ErrorAction SilentlyContinue

# 3. Clear temp extensions
Remove-Item -Path "$env:TEMP\azure_cli_*" -Recurse -Force -ErrorAction SilentlyContinue

# 4. Run Azure CLI again (it will reinitialize)
az account show
```

### Option 3: Use Python Directly (Recommended for Your Use Case)

Since you're running Python code anyway, **skip the Azure CLI and use Python SDKs directly**:

```python
# Your discovery system will use Python Azure SDKs
# This is actually MORE reliable than CLI and MORE integrated

from azure.identity import AzureCliCredential
from azure.monitor.query import LogsQueryClient

# This works EVEN when CLI has permission issues
credential = AzureCliCredential()
client = LogsQueryClient(credential)

# Run your discovery
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "8c7037da-f73b-4545-9e9c-0cc19bd70eb8" \
    --workspace-name "EMC-Sentinel-Instance" \
    --subscription-id "YOUR_SUB_ID" \
    --resource-group "YOUR_RG" \
    --live
```

## If You Already Know Your Workspace Details

**You don't actually need the CLI to list workspaces!**

If you already have:
- Workspace ID: `8c7037da-f73b-4545-9e9c-0cc19bd70eb8`
- Workspace Name: `EMC-Sentinel-Instance`
- Subscription ID: (from your Azure portal)
- Resource Group: (from your Azure portal)

Just run the command directly!

## Finding Subscription and Resource Group Manually

### In Azure Portal:

1. Go to https://portal.azure.com
2. Search for "Log Analytics workspaces"
3. Click on "EMC-Sentinel-Instance"
4. Look at the top-left breadcrumb:
   ```
   Home > Log Analytics workspaces > EMC-Sentinel-Instance
   Subscription: (shows here)
   Resource group: (shows here)
   ```

5. Or look in the JSON view:
   - Click "Properties" on the left
   - Scroll down to see Subscription ID and Resource Group Name

### In Azure CLI (Alternative If CLI Works):

```powershell
# If CLI works, use this instead
az monitor log-analytics workspace show \
    --workspace-name "EMC-Sentinel-Instance" \
    --query "{id:id, resourceGroup:resourceGroup, subscriptionId:subscriptionId}" \
    --output jsonc
```

## Verifying Your Credentials Work

```powershell
# 1. Check if you're logged in
az account show

# If that fails, login:
az login

# 2. Set your subscription if you have multiple
az account set --subscription "YOUR_SUBSCRIPTION_ID"

# 3. Test by listing resources in your subscription
az resource list --resource-type "Microsoft.OperationalInsights/workspaces"
```

## If the Above Doesn't Work

### Nuclear Option: Completely Reinstall Azure CLI

```powershell
# 1. Uninstall via Windows Settings
#    - Settings > Apps > Apps & features
#    - Search for "Azure CLI"
#    - Click Uninstall

# 2. Delete the .azure directory
Remove-Item -Path "$env:USERPROFILE\.azure" -Recurse -Force -ErrorAction SilentlyContinue

# 3. Reinstall from scratch
# Download from https://aka.ms/azure-cli
# Or use winget:
winget install -e --id Microsoft.AzureCLI

# 4. Login again
az login
```

## For Your Discovery System

**The good news:** Your Python discovery system doesn't depend on CLI working perfectly!

The `live_providers.py` module uses:
- `azure-identity` → Works even if CLI is broken
- `azure-monitor-query` → Direct SDK calls
- `requests` → Direct REST API calls

So you can likely run discovery **right now** without fixing CLI:

```bash
cd C:\Dev\sentinel-ops

# Just run it - the Python SDKs will work
python -m sentinel_ops.discovery.orchestrator \
    --workspace-id "8c7037da-f73b-4545-9e9c-0cc19bd70eb8" \
    --workspace-name "EMC-Sentinel-Instance" \
    --subscription-id "12345678-1234-1234-1234-123456789abc" \
    --resource-group "your-resource-group-name" \
    --live
```

The only requirement is:
1. ✅ Python packages installed (already done)
2. ✅ Azure credentials available (from `az login`)
3. ✅ Subscription ID and Resource Group (get from portal)

## Getting Help

If you're still stuck:

1. **Check CLI logs:**
   ```powershell
   $env:AZURE_CLI_CONFIGURATION
   # Check the logs directory mentioned
   ```

2. **Report to Azure CLI:**
   - https://github.com/Azure/azure-cli/issues
   - Include your Python version, OS, and CLI version: `az version`

3. **Use Python directly** - Our live_providers.py is designed to work around CLI issues

## Quick Checklist

- [ ] Try Option 1 (remove and reinstall log-analytics extension)
- [ ] If that doesn't work, try Option 2 (clear cache)
- [ ] If both fail, use Python SDKs directly
- [ ] Get workspace details from Azure Portal if needed
- [ ] Run the discovery command with your actual values

You should be generating live data within 15 minutes! 🚀
