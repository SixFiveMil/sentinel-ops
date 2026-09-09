function Resolve-SentinelWorkspace {
    <#
    .SYNOPSIS
        Auto-resolves Azure Log Analytics / Microsoft Sentinel workspace context (SubscriptionId, ResourceGroupName, WorkspaceName, CustomerId).
    .DESCRIPTION
        When a user provides only WorkspaceId (GUID or Name) or connects via Connect-AzAccount without full ARM parameters,
        this helper resolves the workspace hierarchy using Get-AzContext, Azure Resource Graph, or ARM REST APIs.
        This enables queries to be seamlessly routed via the Azure Resource Manager (ARM) management endpoint,
        which natively accepts standard ARM tokens without requiring separate Log Analytics data-plane consent.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$WorkspaceId,

        [Parameter(Mandatory = $false)]
        [string]$SubscriptionId,

        [Parameter(Mandatory = $false)]
        [string]$ResourceGroupName,

        [Parameter(Mandatory = $false)]
        [string]$WorkspaceName,

        [Parameter(Mandatory = $false)]
        $BearerToken
    )

    # 1. If we already have all 4 identifiers, nothing to resolve
    if ($SubscriptionId -and $ResourceGroupName -and $WorkspaceName -and $WorkspaceId) {
        return [PSCustomObject]@{
            WorkspaceId       = $WorkspaceId
            SubscriptionId    = $SubscriptionId
            ResourceGroupName = $ResourceGroupName
            WorkspaceName     = $WorkspaceName
        }
    }

    # 2. Get active Azure context subscription if SubscriptionId not provided
    $currentSubId = $SubscriptionId
    if (-not $currentSubId -and (Get-Command -Name 'Get-AzContext' -ErrorAction SilentlyContinue)) {
        try {
            $context = Get-AzContext -ErrorAction SilentlyContinue
            if ($context -and $context.Subscription -and $context.Subscription.Id) {
                $currentSubId = [string]$context.Subscription.Id
            }
        }
        catch {}
    }

    # 3. Strategy A: Try Get-AzOperationalInsightsWorkspace if module is available
    if (Get-Command -Name 'Get-AzOperationalInsightsWorkspace' -ErrorAction SilentlyContinue) {
        try {
            $cmdParams = @{ ErrorAction = 'SilentlyContinue' }
            if ($ResourceGroupName) { $cmdParams['ResourceGroupName'] = $ResourceGroupName }
            $workspaces = @(Get-AzOperationalInsightsWorkspace @cmdParams)
            if ($workspaces -and $workspaces.Count -gt 0) {
                $match = $null
                if ($WorkspaceId) {
                    $match = $workspaces | Where-Object {
                        $_.CustomerId.ToString() -eq $WorkspaceId -or $_.Name -eq $WorkspaceId
                    } | Select-Object -First 1
                }
                elseif ($WorkspaceName) {
                    $match = $workspaces | Where-Object { $_.Name -eq $WorkspaceName } | Select-Object -First 1
                }
                elseif ($workspaces.Count -eq 1) {
                    $match = $workspaces[0]
                }

                if ($match) {
                    $matchedSubId = if ($currentSubId) { $currentSubId } else {
                        if ($match.ResourceId -match '/subscriptions/([^/]+)/') { $Matches[1] } else { $null }
                    }
                    return [PSCustomObject]@{
                        WorkspaceId       = $match.CustomerId.ToString()
                        SubscriptionId    = $matchedSubId
                        ResourceGroupName = $match.ResourceGroupName
                        WorkspaceName     = $match.Name
                    }
                }
            }
        }
        catch {
            Write-Verbose "Get-AzOperationalInsightsWorkspace resolution failed: $_"
        }
    }

    # 4. Strategy B: Try Azure Resource Graph via ARM REST API
    # Accepts standard ARM token from Connect-AzAccount and queries across subscriptions
    try {
        $armHeaders = Get-AzAuthHeader -BearerToken $BearerToken -ResourceUrl 'https://management.azure.com/'
        $argUrl = "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01"
        $argKql = "resources | where type =~ 'microsoft.operationalinsights/workspaces' | project id, name, resourceGroup, subscriptionId, customerId = tostring(properties.customerId)"
        if ($WorkspaceId) {
            $argKql += " | where customerId =~ '$WorkspaceId' or name =~ '$WorkspaceId'"
        }
        elseif ($WorkspaceName) {
            $argKql += " | where name =~ '$WorkspaceName'"
        }

        $body = @{ query = $argKql } | ConvertTo-Json
        $res = Invoke-SentinelRest -Uri $argUrl -Method Post -Headers $armHeaders -Body $body
        if ($res -and $res.data -and $res.data.Count -gt 0) {
            $ws = $res.data[0]
            return [PSCustomObject]@{
                WorkspaceId       = [string]$ws.customerId
                SubscriptionId    = [string]$ws.subscriptionId
                ResourceGroupName = [string]$ws.resourceGroup
                WorkspaceName     = [string]$ws.name
            }
        }
    }
    catch {
        Write-Verbose "Azure Resource Graph workspace resolution failed: $_"
    }

    # 5. Strategy C: Try ARM Workspaces list for the current subscription
    if ($currentSubId) {
        try {
            $armHeaders = Get-AzAuthHeader -BearerToken $BearerToken -ResourceUrl 'https://management.azure.com/'
            $listUrl = "https://management.azure.com/subscriptions/$currentSubId/providers/Microsoft.OperationalInsights/workspaces?api-version=2022-10-01"
            $res = Invoke-SentinelRest -Uri $listUrl -Method Get -Headers $armHeaders
            if ($res -and $res.value -and $res.value.Count -gt 0) {
                $match = $null
                if ($WorkspaceId) {
                    $match = $res.value | Where-Object {
                        $_.properties.customerId -eq $WorkspaceId -or $_.name -eq $WorkspaceId
                    } | Select-Object -First 1
                }
                elseif ($WorkspaceName) {
                    $match = $res.value | Where-Object { $_.name -eq $WorkspaceName } | Select-Object -First 1
                }
                elseif ($res.value.Count -eq 1) {
                    $match = $res.value[0]
                }

                if ($match) {
                    $rg = if ($match.id -match '/resourcegroups/([^/]+)/') { $Matches[1] } else { $ResourceGroupName }
                    return [PSCustomObject]@{
                        WorkspaceId       = [string]$match.properties.customerId
                        SubscriptionId    = $currentSubId
                        ResourceGroupName = $rg
                        WorkspaceName     = [string]$match.name
                    }
                }
            }
        }
        catch {
            Write-Verbose "ARM workspace list resolution failed: $_"
        }
    }

    # 6. Fallback to whatever inputs we had
    return [PSCustomObject]@{
        WorkspaceId       = $WorkspaceId
        SubscriptionId    = if ($SubscriptionId) { $SubscriptionId } else { $currentSubId }
        ResourceGroupName = $ResourceGroupName
        WorkspaceName     = $WorkspaceName
    }
}
