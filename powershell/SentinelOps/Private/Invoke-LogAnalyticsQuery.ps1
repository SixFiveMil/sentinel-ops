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
        [string]$BearerToken,

        [Parameter(Mandatory = $false)]
        [string]$Operation = 'Query'
    )

    $body = @{ query = $KqlQuery } | ConvertTo-Json
    $lastError = $null

    # Method 1: ARM Management Endpoint (accepts standard management.azure.com token)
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
            Write-Verbose "ARM query failed for ${Operation} - $_. Falling back to data plane API..."
        }
    }

    # Method 2: Log Analytics Data Plane Endpoint (https://api.loganalytics.io)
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

    # Method 3: Invoke-AzOperationalInsightsQuery if module is installed
    if (Get-Command -Name 'Invoke-AzOperationalInsightsQuery' -ErrorAction SilentlyContinue) {
        try {
            $wsTarget = if ($WorkspaceId) { $WorkspaceId } else { $WorkspaceName }
            $res = Invoke-AzOperationalInsightsQuery -WorkspaceId $wsTarget -Query $KqlQuery -ErrorAction Stop
            if ($res -and $res.Results) {
                # Convert results to table-like structure
                return @{
                    rows = $res.Results
                }
            }
        }
        catch {
            $lastError = $_
            Write-Verbose "Invoke-AzOperationalInsightsQuery failed for ${Operation} - $_"
        }
    }

    if ($lastError) {
        throw $lastError
    }
    throw "Failed to execute query for $Operation. Ensure valid workspace identifiers and credentials are provided."
}
