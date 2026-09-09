function Get-SentinelIOCPosture {
    <#
    .SYNOPSIS
        Evaluates Threat Intelligence indicator (IOC) inventory, distribution, and confidence.
    .DESCRIPTION
        Queries ThreatIntelligenceIndicator table in Microsoft Sentinel to summarize indicator health,
        active vs. expired ratios, confidence distribution, and IOC types (IP, Domain, URL, Hash).
    .PARAMETER WorkspaceId
        The Log Analytics Workspace Customer ID (GUID).
    .PARAMETER SubscriptionId
        Azure Subscription ID (GUID).
    .PARAMETER ResourceGroupName
        Resource Group name containing workspace.
    .PARAMETER WorkspaceName
        Log Analytics Workspace Name.
    .PARAMETER Demo
        Generates simulated IOC posture data for offline evaluation.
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
        return [PSCustomObject]@{
            TotalIndicators        = 5420
            ActiveIndicators       = 4810
            ExpiredIndicators      = 610
            HighConfidenceCount    = 1240
            MediumConfidenceCount  = 2300
            LowConfidenceCount     = 1270
            ByType                 = [ordered]@{
                'ipv4-addr'   = 2400
                'domain-name' = 1850
                'url'         = 720
                'file-sha256' = 450
            }
            ThreatTypes            = [ordered]@{
                'malware'  = 2100
                'c2'       = 1600
                'phishing' = 1110
            }
            Observations           = @('IOC inventory has strong network and endpoint coverage with 78% high/medium confidence.')
        }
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

    $summaryKql = @"
ThreatIntelligenceIndicator
| summarize arg_max(TimeGenerated, *) by IndicatorId
| summarize 
    Total = count(),
    Active = countif(Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())),
    Expired = countif(Active == false or ExpirationDateTime <= now()),
    HighConfidence = countif(ConfidenceScore >= 70),
    MedConfidence = countif(ConfidenceScore >= 40 and ConfidenceScore < 70),
    LowConfidence = countif(ConfidenceScore < 40 or isnull(ConfidenceScore))
"@

    $total = 0; $active = 0; $expired = 0; $high = 0; $med = 0; $low = 0
    try {
        $res = Invoke-LogAnalyticsQuery -KqlQuery $summaryKql @queryParams -Operation 'IOC summary'
        if ($res -and $res.rows -and $res.rows.Count -gt 0) {
            $r = $res.rows[0]
            $total = [int]$r[0]
            $active = [int]$r[1]
            $expired = [int]$r[2]
            $high = [int]$r[3]
            $med = [int]$r[4]
            $low = [int]$r[5]
        }
    }
    catch {
        Write-Warning "Could not query ThreatIntelligenceIndicator summary: $_"
    }

    # Query by type
    $typeKql = @"
ThreatIntelligenceIndicator
| summarize arg_max(TimeGenerated, *) by IndicatorId
| where Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())
| extend Type = case(
    isnotempty(NetworkIP) or isnotempty(NetworkDestinationIP) or isnotempty(NetworkSourceIP), 'ipv4-addr',
    isnotempty(DomainName), 'domain-name',
    isnotempty(Url), 'url',
    isnotempty(FileHashValue), 'file-hash',
    isnotempty(EmailSenderAddress), 'email-addr',
    'other')
| summarize Count = count() by Type
| order by Count desc
"@

    $byType = [ordered]@{}
    try {
        $tRes = Invoke-LogAnalyticsQuery -KqlQuery $typeKql @queryParams -Operation 'IOC type distribution'
        if ($tRes -and $tRes.rows) {
            foreach ($row in $tRes.rows) {
                $byType[[string]$row[0]] = [int]$row[1]
            }
        }
    }
    catch {
        Write-Verbose "Could not query IOC types: $_"
    }

    $observations = @()
    if ($total -eq 0) {
        $observations += "No indicators found in ThreatIntelligenceIndicator table. Consider enabling Microsoft Defender TI or TAXII feeds."
    }
    elseif ($expired -gt $active) {
        $observations += "High expiration rate: $expired of $total indicators are expired."
    }

    return [PSCustomObject]@{
        TotalIndicators       = $total
        ActiveIndicators      = $active
        ExpiredIndicators     = $expired
        HighConfidenceCount   = $high
        MediumConfidenceCount = $med
        LowConfidenceCount    = $low
        ByType                = $byType
        Observations          = $observations
    }
}
