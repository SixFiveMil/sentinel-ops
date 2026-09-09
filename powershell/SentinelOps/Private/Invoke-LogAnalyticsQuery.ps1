function Invoke-LogAnalyticsQuery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$KqlQuery,

        [Parameter(Mandatory = $false)]
        [string]$WorkspaceId,

        [Parameter(Mandatory = $false)]
        [string]$SubscriptionId,

        [Parameter(Mandatory = $false)]
        [string]$ResourceGroupName,

        [Parameter(Mandatory = $false)]
        [string]$WorkspaceName,

        [Parameter(Mandatory = $false)]
        $BearerToken,

        [Parameter(Mandatory = $false)]
        [string]$Operation = 'Query'
    )

    # Auto-resolve workspace hierarchy if incomplete
    if (-not ($SubscriptionId -and $ResourceGroupName -and $WorkspaceName)) {
        try {
            $resolved = Resolve-SentinelWorkspace `
                -WorkspaceId $WorkspaceId `
                -SubscriptionId $SubscriptionId `
                -ResourceGroupName $ResourceGroupName `
                -WorkspaceName $WorkspaceName `
                -BearerToken $BearerToken

            if ($resolved) {
                if (-not $WorkspaceId) { $WorkspaceId = $resolved.WorkspaceId }
                if (-not $SubscriptionId) { $SubscriptionId = $resolved.SubscriptionId }
                if (-not $ResourceGroupName) { $ResourceGroupName = $resolved.ResourceGroupName }
                if (-not $WorkspaceName) { $WorkspaceName = $resolved.WorkspaceName }
            }
        }
        catch {
            Write-Verbose "Auto-resolving workspace hierarchy failed: $_"
        }
    }

    $body = @{ query = $KqlQuery } | ConvertTo-Json
    $lastError = $null

    # Method 1: ARM Management Endpoint (accepts standard management.azure.com token from Connect-AzAccount)
    if ($SubscriptionId -and $ResourceGroupName -and $WorkspaceName) {
        try {
            $armHeaders = Get-AzAuthHeader -BearerToken $BearerToken -ResourceUrl 'https://management.azure.com/'
            $armUrl = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName/api/query?api-version=2020-08-01"
            $res = Invoke-SentinelRest -Uri $armUrl -Method Post -Headers $armHeaders -Body $body
            if ($res -and $res.tables) {
                return $res.tables[0]
            }
        }
        catch {
            $lastError = $_
            Write-Verbose "ARM query failed for ${Operation} - $_"
        }
    }

    # Method 2: Invoke-AzOperationalInsightsQuery if module is installed in PowerShell session
    if (Get-Command -Name 'Invoke-AzOperationalInsightsQuery' -ErrorAction SilentlyContinue) {
        try {
            $wsTarget = if ($WorkspaceId) { $WorkspaceId } else { $WorkspaceName }
            if ($wsTarget) {
                $res = Invoke-AzOperationalInsightsQuery -WorkspaceId $wsTarget -Query $KqlQuery -ErrorAction Stop
                if ($res -and $res.Results) {
                    # Convert PSCustomObject results to array-of-arrays compatible with $res.tables[0]
                    $rows = @()
                    foreach ($item in $res.Results) {
                        $vals = @()
                        foreach ($prop in $item.PSObject.Properties) {
                            $vals += $prop.Value
                        }
                        $rows += ,@($vals)
                    }
                    return @{ rows = $rows }
                }
            }
        }
        catch {
            $lastError = $_
            Write-Verbose "Invoke-AzOperationalInsightsQuery failed for ${Operation} - $_"
        }
    }

    # Method 3: Log Analytics Data Plane Endpoint (https://api.loganalytics.io)
    # Only attempted if WorkspaceId is available AND a dedicated data-plane token can be acquired
    if ($WorkspaceId) {
        try {
            $dataHeaders = Get-AzAuthHeader -BearerToken $BearerToken -ResourceUrl 'https://api.loganalytics.io'
            $dataUrl = "https://api.loganalytics.io/v1/workspaces/$WorkspaceId/query"
            $res = Invoke-SentinelRest -Uri $dataUrl -Method Post -Headers $dataHeaders -Body $body
            if ($res -and $res.tables) {
                return $res.tables[0]
            }
        }
        catch {
            $lastError = $_
            Write-Verbose "Data-plane API query failed for ${Operation} - $_"
        }
    }

    if ($lastError) {
        throw "Log Analytics query failed for $Operation`: $($lastError.Exception.Message). Check that you have ran 'Connect-AzAccount' and have 'Log Analytics Reader' permissions on workspace '$WorkspaceName' (ID: $WorkspaceId)."
    }
    throw "Failed to execute query for $Operation. Ensure valid workspace identifiers (WorkspaceId, WorkspaceName, ResourceGroupName, or SubscriptionId) and credentials are provided."
}
