function Get-SentinelSchema {
    <#
    .SYNOPSIS
        Discovers active tables, schemas, and data connectors in a Microsoft Sentinel workspace.
    .DESCRIPTION
        Inspects Log Analytics ingestion activity and column definitions via KQL getschema.
        Strictly preserves privacy: zero sample rows or raw customer payloads are collected.
    .PARAMETER WorkspaceId
        The Log Analytics Workspace Customer ID (GUID).
    .PARAMETER SubscriptionId
        Azure Subscription ID (GUID).
    .PARAMETER ResourceGroupName
        Resource Group name containing the workspace.
    .PARAMETER WorkspaceName
        Log Analytics Workspace Name.
    .PARAMETER Demo
        Generates simulated enterprise table schemas for offline testing without Azure connectivity.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Live')]
    param(
        [Parameter(Mandatory = $false, ParameterSetName = 'Live', Position = 0)]
        [string]$WorkspaceId,

        [Parameter(Mandatory = $false, ParameterSetName = 'Live')]
        [string]$SubscriptionId,

        [Parameter(Mandatory = $false, ParameterSetName = 'Live')]
        [string]$ResourceGroupName,

        [Parameter(Mandatory = $false, ParameterSetName = 'Live')]
        [string]$WorkspaceName,

        [Parameter(Mandatory = $false)]
        $BearerToken,

        [Parameter(Mandatory = $true, ParameterSetName = 'Demo')]
        [switch]$Demo
    )

    if ($Demo) {
        Write-Verbose "Generating synthetic demo workspace schema..."
        return @(
            [PSCustomObject]@{
                TableName          = 'SigninLogs'
                Domain             = 'Identity'
                Connectors         = @('Microsoft Entra ID (Azure AD)')
                ColumnCount        = 35
                Columns            = @('TimeGenerated', 'UserPrincipalName', 'IPAddress', 'Location', 'ResultType')
                IngestionMB7d      = 1420.5
                LastIngested       = '2026-09-09T12:00:00Z'
                HasTimeGenerated   = $true
            },
            [PSCustomObject]@{
                TableName          = 'CommonSecurityLog'
                Domain             = 'Network'
                Connectors         = @('Common Event Format (CEF)')
                ColumnCount        = 48
                Columns            = @('TimeGenerated', 'DestinationIP', 'SourceIP', 'RequestURL', 'DeviceVendor')
                IngestionMB7d      = 8940.2
                LastIngested       = '2026-09-09T12:30:00Z'
                HasTimeGenerated   = $true
            },
            [PSCustomObject]@{
                TableName          = 'DeviceProcessEvents'
                Domain             = 'Endpoint'
                Connectors         = @('Microsoft Defender for Endpoint')
                ColumnCount        = 42
                Columns            = @('TimeGenerated', 'FileName', 'ProcessCommandLine', 'SHA256', 'AccountName')
                IngestionMB7d      = 3210.0
                LastIngested       = '2026-09-09T12:15:00Z'
                HasTimeGenerated   = $true
            },
            [PSCustomObject]@{
                TableName          = 'DnsEvents'
                Domain             = 'Network'
                Connectors         = @('Windows DNS Analytics')
                ColumnCount        = 22
                Columns            = @('TimeGenerated', 'QueryName', 'ClientIP')
                IngestionMB7d      = 1850.3
                LastIngested       = '2026-09-09T12:10:00Z'
                HasTimeGenerated   = $true
            },
            [PSCustomObject]@{
                TableName          = 'ThreatIntelligenceIndicator'
                Domain             = 'SecOps'
                Connectors         = @('Microsoft Sentinel Threat Intelligence (TAXII / Upload API)')
                ColumnCount        = 30
                Columns            = @('TimeGenerated', 'IndicatorId', 'NetworkIP', 'DomainName', 'Url', 'FileHashValue')
                IngestionMB7d      = 12.4
                LastIngested       = '2026-09-09T11:00:00Z'
                HasTimeGenerated   = $true
            }
        )
    }

    # Auto-resolve workspace parameters if missing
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
        catch {}
    }

    $queryParams = @{
        WorkspaceId       = $WorkspaceId
        SubscriptionId    = $SubscriptionId
        ResourceGroupName = $ResourceGroupName
        WorkspaceName     = $WorkspaceName
        BearerToken       = $BearerToken
    }

    # Step 1: Query 7-day ingestion activity by table from Usage
    $usageKql = "Usage | where TimeGenerated > ago(7d) | summarize IngestionMB = round(sum(Quantity), 2), LastIngested = max(TimeGenerated) by DataType | order by IngestionMB desc"
    $tableMeta = @{}

    try {
        $table0 = Invoke-LogAnalyticsQuery -KqlQuery $usageKql @queryParams -Operation 'Usage table scan'
        if ($table0 -and $table0.rows) {
            foreach ($row in $table0.rows) {
                $tname = [string]$row[0]
                $mb = [double]$row[1]
                $last = [string]$row[2]
                $tableMeta[$tname] = @{
                    IngestionMB7d = $mb
                    LastIngested  = $last
                }
            }
        }
    }
    catch {
        Write-Warning "Could not query Usage table: $_. Falling back to table search."
    }

    # Step 2: Fallback search if Usage table is empty
    if ($tableMeta.Count -eq 0) {
        $searchKql = "search * | summarize count() by `$table | project Table=`$table | order by Table asc"
        try {
            $table0 = Invoke-LogAnalyticsQuery -KqlQuery $searchKql @queryParams -Operation 'Table search'
            if ($table0 -and $table0.rows) {
                foreach ($row in $table0.rows) {
                    $tname = [string]$row[0]
                    $tableMeta[$tname] = @{
                        IngestionMB7d = 0.0
                        LastIngested  = $null
                    }
                }
            }
        }
        catch {
            Write-Error "Table discovery failed: $_"
            return @()
        }
    }

    # Step 3: For each table, query schema via getschema (pure metadata, zero raw rows)
    $results = @()
    foreach ($tblName in $tableMeta.Keys) {
        $schemaKql = "$tblName | getschema"
        $columns = @()
        $hasTimeGen = $false

        try {
            $sTable = Invoke-LogAnalyticsQuery -KqlQuery $schemaKql @queryParams -Operation "Schema for $tblName"
            if ($sTable -and $sTable.rows) {
                foreach ($colRow in $sTable.rows) {
                    $colName = [string]$colRow[0]
                    $columns += $colName
                    if ($colName.ToLowerInvariant() -eq 'timegenerated') {
                        $hasTimeGen = $true
                    }
                }
            }
        }
        catch {
            Write-Verbose "Could not retrieve schema for ${tblName} - $_"
        }

        # Classify domain and connectors
        $domain = 'Custom/Other'
        $conns = @()
        $lower = $tblName.ToLowerInvariant()
        if ($lower -like '*signin*' -or $lower -like '*identity*' -or $lower -like '*aad*') {
            $domain = 'Identity'
            $conns = @('Microsoft Entra ID')
        }
        elseif ($lower -like '*device*' -or $lower -like '*process*' -or $lower -like '*securityevent*' -or $lower -like '*sysmon*') {
            $domain = 'Endpoint'
            $conns = @('Microsoft Defender for Endpoint')
        }
        elseif ($lower -like '*commonsecuritylog*' -or $lower -like '*syslog*' -or $lower -like '*dns*') {
            $domain = 'Network'
            $conns = @('Common Event Format (CEF) / Syslog')
        }
        elseif ($lower -like '*azure*' -or $lower -like '*cloud*') {
            $domain = 'Cloud'
            $conns = @('Azure Infrastructure')
        }
        elseif ($lower -like '*threatintel*' -or $lower -like '*alert*' -or $lower -like '*incident*') {
            $domain = 'SecOps'
            $conns = @('Microsoft Sentinel Threat Intelligence')
        }

        $meta = $tableMeta[$tblName]
        $results += [PSCustomObject]@{
            TableName        = $tblName
            Domain           = $domain
            Connectors       = $conns
            ColumnCount      = $columns.Count
            Columns          = $columns
            IngestionMB7d    = $meta.IngestionMB7d
            LastIngested     = $meta.LastIngested
            HasTimeGenerated = $hasTimeGen
        }
    }

    return ($results | Sort-Object IngestionMB7d -Descending)
}
