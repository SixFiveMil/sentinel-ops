#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Quick Test Script: Verify Azure Credentials and Workspace Access
Runs WITHOUT requiring Azure CLI to work perfectly
"""

import sys
import json
from pathlib import Path

# Fix Windows encoding
if sys.platform == "win32":
    import io
    sys.stdout.reconfigure(encoding='utf-8')

# Add sentinel_ops to path
sys.path.insert(0, str(Path(__file__).parent))

def test_credentials():
    """Test if Azure credentials are available"""
    print("\n" + "="*70)
    print("STEP 1: Testing Azure Credentials")
    print("="*70)
    
    try:
        from azure.identity import AzureCliCredential
        print("✓ azure-identity imported successfully")
        
        credential = AzureCliCredential()
        print("✓ AzureCliCredential created")
        
        # Try to get a token (this proves credentials work)
        token = credential.get_token("https://management.azure.com/.default")
        print("✓ Successfully obtained Azure token")
        print(f"  Token expires: {token.expires_on}")
        
        return True, credential
    except Exception as e:
        print(f"✗ Credential error: {e}")
        print("\n  SOLUTION: Run 'az login' to authenticate")
        return False, None


def test_subscription(credential):
    """Test getting subscription info"""
    print("\n" + "="*70)
    print("STEP 2: Getting Subscription Information")
    print("="*70)
    
    try:
        import subprocess
        result = subprocess.run(
            ["az", "account", "show", "--output", "json"],
            capture_output=True,
            text=True,
            timeout=10
        )
        
        if result.returncode == 0:
            account = json.loads(result.stdout)
            print(f"✓ Current subscription: {account['name']}")
            print(f"  Subscription ID: {account['id']}")
            print(f"  User: {account['user'].get('name', 'unknown')}")
            return True, account['id']
        else:
            print(f"✗ Error: {result.stderr}")
            return False, None
    except Exception as e:
        print(f"✗ Error getting subscription: {e}")
        return False, None


def test_workspace_access(credential, workspace_id, subscription_id=None):
    """Test accessing Log Analytics workspace"""
    print("\n" + "="*70)
    print("STEP 3: Testing Workspace Access")
    print("="*70)
    
    try:
        from azure.monitor.query import LogsQueryClient
        
        client = LogsQueryClient(credential)
        print("✓ LogsQueryClient created")
        
        # Simple KQL query
        query = "print 'Success!' | take 1"
        
        result = client.query_workspace(
            workspace_id,
            query,
            timespan=None
        )
        print(f"✓ Query successful!")
        print(f"  Workspace ID: {workspace_id}")
        return True
    except Exception as e:
        print(f"✗ Workspace error: {e}")
        print(f"\n  Possible issues:")
        print(f"  1. Workspace ID incorrect: {workspace_id}")
        print(f"  2. User doesn't have Log Analytics Reader permissions")
        print(f"  3. Workspace doesn't exist")
        return False


def test_management_api(credential, subscription_id, resource_group):
    """Test Azure Management API (for Analytics Rules, etc.)"""
    print("\n" + "="*70)
    print("STEP 4: Testing Azure Management API")
    print("="*70)
    
    try:
        import requests
        
        token = credential.get_token("https://management.azure.com/.default")
        
        # Try to list resources in the resource group
        url = f"https://management.azure.com/subscriptions/{subscription_id}/resourceGroups/{resource_group}/resources?api-version=2021-04-01"
        
        headers = {
            "Authorization": f"Bearer {token.token}",
            "Content-Type": "application/json"
        }
        
        response = requests.get(url, headers=headers, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            count = len(data.get("value", []))
            print(f"✓ Management API access successful!")
            print(f"  Resource Group: {resource_group}")
            print(f"  Resources found: {count}")
            return True
        else:
            print(f"✗ Error: HTTP {response.status_code}")
            print(f"  Response: {response.text[:200]}")
            return False
    except Exception as e:
        print(f"✗ Management API error: {e}")
        return False


def main():
    """Run all tests"""
    print("\n" + "="*70)
    print("Azure Credentials and Workspace Connectivity Test")
    print("="*70)
    
    # Test 1: Credentials
    cred_ok, credential = test_credentials()
    if not cred_ok:
        print("\n❌ CREDENTIALS TEST FAILED")
        print("Next step: Run 'az login' and try again")
        return False
    
    # Test 2: Subscription
    sub_ok, subscription_id = test_subscription(credential)
    if not sub_ok:
        print("\n⚠️  Subscription lookup failed (but credentials OK)")
        print("You can still provide subscription ID manually")
    
    # Test 3: Workspace (this is what matters for live discovery)
    workspace_id = "8c7037da-f73b-4545-9e9c-0cc19bd70eb8"
    
    print(f"\nTesting workspace: {workspace_id}")
    workspace_ok = test_workspace_access(credential, workspace_id, subscription_id)
    
    if not workspace_ok:
        print("\n⚠️  Workspace access failed")
        print("Check:")
        print("  1. Workspace ID is correct")
        print("  2. You have Log Analytics Reader role")
        print("  3. Workspace exists and is accessible")
    
    # Test 4: Management API (if we have subscription and resource group)
    if sub_ok:
        # Try to find the resource group for EMC-Sentinel-Instance
        print("\nAttempting to find EMC-Sentinel-Instance resource group...")
        try:
            import subprocess
            result = subprocess.run(
                [
                    "az", "monitor", "log-analytics", "workspace", "show",
                    "--workspace-name", "EMC-Sentinel-Instance",
                    "--query", "resourceGroup",
                    "--output", "json"
                ],
                capture_output=True,
                text=True,
                timeout=10
            )
            if result.returncode == 0:
                rg = json.loads(result.stdout)
                print(f"Found resource group: {rg}")
                mgmt_ok = test_management_api(credential, subscription_id, rg)
            else:
                print(f"Could not find workspace: {result.stderr[:100]}")
                mgmt_ok = False
        except Exception as e:
            print(f"Could not query workspace: {e}")
            mgmt_ok = False
    else:
        mgmt_ok = None
    
    print("\n" + "="*70)
    print("TEST SUMMARY")
    print("="*70)
    print("OK Credentials:        {}".format('PASS' if cred_ok else 'FAIL'))
    print("{} Subscription:       {}".format('OK' if sub_ok else 'WARNING', 'PASS' if sub_ok else 'WARNING (optional)'))
    print("{} Workspace Access:   {}".format('OK' if workspace_ok else 'FAIL', 'PASS' if workspace_ok else 'FAIL'))
    if mgmt_ok is not None:
        print("{} Management API:     {}".format('OK' if mgmt_ok else 'WARNING', 'PASS' if mgmt_ok else 'WARNING'))
    
    print("\n" + "="*70)
    
    if cred_ok and workspace_ok:
        print("SUCCESS - YOU'RE READY TO RUN LIVE DISCOVERY!")
        print("\nNext step:")
        print("  python -m sentinel_ops.discovery.orchestrator \\")
        print("      --workspace-id '8c7037da-f73b-4545-9e9c-0cc19bd70eb8' \\")
        print("      --workspace-name 'EMC-Sentinel-Instance' \\")
        print("      --subscription-id 'YOUR_SUB_ID' \\")
        print("      --resource-group 'YOUR_RG' \\")
        print("      --live")
        return True
    elif cred_ok:
        print("WARNING - CREDENTIALS OK, BUT WORKSPACE ACCESS FAILED")
        print("\nCheck:")
        print("  1. Workspace ID is correct: 8c7037da-f73b-4545-9e9c-0cc19bd70eb8")
        print("  2. You have 'Log Analytics Reader' or higher role")
        print("  3. Workspace is not deleted or moved")
        return False
    else:
        print("ERROR - CREDENTIALS FAILED")
        print("\nFix: Run 'az login' and try again")
        return False


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
