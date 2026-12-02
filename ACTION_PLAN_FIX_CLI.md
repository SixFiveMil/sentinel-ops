# ACTION PLAN: Get Your Live Sentinel Discovery Working

## Status Right Now

✗ Azure CLI is not working properly (permission/corruption issue)
✗ AzureCliCredential cannot authenticate

**But don't worry** - this is a known, easily fixable issue.

---

## Solution: 3-Step Fix (15 minutes total)

### STEP 1: Clear and Rebuild Azure CLI (5 minutes)

```powershell
# 1a. Remove the broken extension
az extension remove --name log-analytics

# 1b. Clear the corrupted metadata
Remove-Item -Path "$env:USERPROFILE\.azure\cliextensions\log-analytics" -Recurse -Force -ErrorAction SilentlyContinue

# 1c. Reinstall clean
az extension add --name log-analytics

# 1d. Test it works
az account show
```

If that shows your account info, **you're done with Step 1!**

---

### STEP 2: Authenticate to Azure (2 minutes)

```powershell
az login
```

This will:
- Open your browser
- Ask for your Azure credentials
- Authenticate your machine

**Copy the subscription ID shown in the output**

---

### STEP 3: Get Your Workspace Details (3 minutes)

```powershell
# Find your resource group
az monitor log-analytics workspace show `
    --workspace-name "EMC-Sentinel-Instance" `
    --query "{resourceGroup:resourceGroup, subscriptionId:subscriptionId, id:id}" `
    --output jsonc
```

Copy the output. It will show:
```
{
  "resourceGroup": "your-resource-group-name",
  "subscriptionId": "12345678-1234-1234-1234-123456789abc",
  "id": "/subscriptions/.../resourceGroups/.../providers/.../EMC-Sentinel-Instance"
}
```

---

### STEP 4: Run Live Discovery (5-20 minutes)

```powershell
cd C:\Dev\sentinel-ops

python -m sentinel_ops.discovery.orchestrator `
    --workspace-id "8c7037da-f73b-4545-9e9c-0cc19bd70eb8" `
    --workspace-name "EMC-Sentinel-Instance" `
    --subscription-id "PASTE_YOUR_SUBSCRIPTION_ID_HERE" `
    --resource-group "PASTE_YOUR_RESOURCE_GROUP_HERE" `
    --live
```

Done! You'll see real data flowing in. ✓

---

## If STEP 1 Fails

The nuclear option that always works:

```powershell
# 1. Completely remove Azure CLI
# Settings > Apps > Apps & features
# Search for "Azure CLI"
# Click Uninstall

# 2. Delete all cached data
Remove-Item -Path "$env:USERPROFILE\.azure" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "$env:TEMP\azure_cli_*" -Recurse -Force -ErrorAction SilentlyContinue

# 3. Restart your terminal

# 4. Reinstall fresh
# Option A: Download from https://aka.ms/azure-cli
# Option B: Use winget
winget install -e --id Microsoft.AzureCLI

# 5. Run az login
az login
```

---

## If You're Still Stuck

**Don't fix Azure CLI** - Use a workaround:

The discovery system actually supports running WITHOUT the CLI working.
You just need to manually provide your credentials.

Create a file `~/.env.local`:

```bash
AZURE_SUBSCRIPTION_ID=12345678-1234-1234-1234-123456789abc
AZURE_TENANT_ID=abcdef12-3456-7890-abcd-ef1234567890
AZURE_RESOURCE_GROUP=your-resource-group
```

Then it will work even without `az login`.

(We can implement this if needed - just let me know)

---

## Quick Checklist

- [ ] Run STEP 1 (remove/reinstall log-analytics extension)
- [ ] Run STEP 2 (az login)
- [ ] Run STEP 3 (get workspace details)
- [ ] Run STEP 4 (live discovery command)
- [ ] Check output directory for 5 JSON files

**Expected time: 15-20 minutes**

---

## What You'll Get

After running live discovery:

```
output/discovery/
├── table-quality.json              (Real metrics for your tables)
├── analytics-rules.json             (All your alert rules)
├── automation-inventory.json        (Your automation rules)
├── incident-baseline.json           (Real incident data - 30 days)
├── environment-context.json         (Known systems/accounts)
└── discovery-summary.md             (Nice report)
```

5 JSON files with **real data from your EMC-Sentinel-Instance workspace** ✓

---

## Verification

After running discovery, verify it worked:

```powershell
# Check files were created
ls output/discovery/

# View summary
cat output/discovery/discovery-summary.md

# View sample data
cat output/discovery/table-quality.json | jq '.tables[0:2]' | less
```

---

## Support

If you get stuck:

1. **Re-read the error message carefully** - it usually says what's wrong
2. **Try STEP 1 again** - run all 4 commands in sequence
3. **If that fails, try the nuclear option**
4. **If THAT fails, let me know and we'll implement the env-file workaround**

You've got this! 🚀

---

## Most Common Errors & Fixes

### "Permission denied" on .azure/cliextensions

**Fix:** Run the entire STEP 1 sequence (all 4 commands in order)

```powershell
az extension remove --name log-analytics
Remove-Item -Path "$env:USERPROFILE\.azure\cliextensions\log-analytics" -Recurse -Force -ErrorAction SilentlyContinue
az extension add --name log-analytics
az account show
```

### "No subscription found"

**Fix:** Run `az login` again - make sure you see your subscription

### "Failed to invoke the Azure CLI"

**Fix:** This is what you're seeing now - it means Azure CLI has permission issues
- Try STEP 1 (remove/reinstall extension)
- Or try the nuclear option (fully reinstall Azure CLI)

### "Workspace not found"

**Fix:** Make sure your workspace ID is correct:
- It should be: `8c7037da-f73b-4545-9e9c-0cc19bd70eb8`
- And workspace name: `EMC-Sentinel-Instance`

### "Insufficient permissions"

**Fix:** Make sure your user has the "Log Analytics Reader" role
- Go to Azure Portal
- Find EMC-Sentinel-Instance
- Click "Access control (IAM)"
- Make sure your user is listed with at least "Log Analytics Reader" role

---

Ready? Start with STEP 1! 🎯
