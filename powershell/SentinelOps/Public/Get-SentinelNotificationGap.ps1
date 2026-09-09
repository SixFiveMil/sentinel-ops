function Get-SentinelNotificationGap {
    <#
    .SYNOPSIS
        Evaluates detection and notification gaps across active data sources, alert rules, and playbooks.
    .DESCRIPTION
        Identifies active ingesting tables that lack detection rules, and alert rules creating incidents
        without automated notification playbooks (email, Teams, Slack, ServiceNow).
    .PARAMETER Tables
        Table objects output from Get-SentinelSchema.
    .PARAMETER SubscriptionId
        Azure Subscription ID.
    .PARAMETER ResourceGroupName
        Resource Group name containing Sentinel workspace.
    .PARAMETER WorkspaceName
        Workspace name.
    .PARAMETER Demo
        Generates simulated notification gap data for offline testing.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Live')]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ParameterSetName = 'Live')]
        [Parameter(Mandatory = $false, ParameterSetName = 'Demo')]
        [psobject[]]$Tables,

        [Parameter(Mandatory = $false, ParameterSetName = 'Live')]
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
            TotalAlertRules            = 1
            EnabledAlertRules          = 1
            TotalAutomationRules       = 1
            HasActivePlaybooks         = $false
            UnactionedIncidentsWarning = $true
            UnmonitoredSources         = @(
                [PSCustomObject]@{ TableName = 'CommonSecurityLog'; Domain = 'Network'; IngestionMB7d = 8940.2; Risk = 'High Blindspot' },
                [PSCustomObject]@{ TableName = 'DeviceProcessEvents'; Domain = 'Endpoint'; IngestionMB7d = 3210.0; Risk = 'High Blindspot' },
                [PSCustomObject]@{ TableName = 'DnsEvents'; Domain = 'Network'; IngestionMB7d = 1850.3; Risk = 'High Blindspot' }
            )
            HighPriorityGaps           = @(
                "Unmonitored Network source: 'CommonSecurityLog' is ingesting data without any active detection rules.",
                "Unmonitored Endpoint source: 'DeviceProcessEvents' is ingesting data without any active detection rules.",
                "No incident notification playbooks configured: Alert rules create incidents, but no automation rules trigger emails, Teams/Slack alerts, or ticketing."
            )
            RecommendedPlaybooks       = @(
                [PSCustomObject]@{ Name = 'Send-Incident-Email-Notification'; Type = 'Logic App Playbook'; Action = 'Email SOC on High/Med incidents' },
                [PSCustomObject]@{ Name = 'Post-Incident-Teams-Webhook'; Type = 'Logic App Playbook'; Action = 'Post incident card to Teams/Slack' },
                [PSCustomObject]@{ Name = 'Create-ITSM-ServiceNow-Incident'; Type = 'Logic App Playbook'; Action = 'Open ServiceNow ticket on incident creation' }
            )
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
                if (-not $SubscriptionId) { $SubscriptionId = $resolved.SubscriptionId }
                if (-not $ResourceGroupName) { $ResourceGroupName = $resolved.ResourceGroupName }
                if (-not $WorkspaceName) { $WorkspaceName = $resolved.WorkspaceName }
            }
        }
        catch {}
    }

    $headers = Get-AzAuthHeader -BearerToken $BearerToken -ResourceUrl 'https://management.azure.com/'
    $apiVersion = "2023-11-01"

    # Step 1: Fetch alert rules
    $rulesUrl = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName/providers/Microsoft.SecurityInsights/alertRules?api-version=$apiVersion"
    $alertRules = @()
    try {
        $res = Invoke-SentinelRest -Uri $rulesUrl -Headers $headers
        if ($res.value) {
            $alertRules = $res.value
        }
    }
    catch {
        Write-Warning "Could not fetch alert rules via REST API: $_"
    }

    # Step 2: Fetch automation rules
    $autoUrl = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName/providers/Microsoft.SecurityInsights/automationRules?api-version=$apiVersion"
    $autoRules = @()
    $hasPlaybooks = $false
    try {
        $aRes = Invoke-SentinelRest -Uri $autoUrl -Headers $headers
        if ($aRes.value) {
            $autoRules = $aRes.value
            foreach ($ar in $autoRules) {
                $arProps = if ($ar.PSObject.Properties['properties']) { $ar.properties } else { $ar }
                if ($arProps -and $arProps.PSObject.Properties['actions']) {
                    $actions = $arProps.actions
                    if ($actions) {
                        $json = ($actions | ConvertTo-Json).ToLowerInvariant()
                        if ($json -like '*runplaybook*' -or $json -like '*logicapp*') {
                            $hasPlaybooks = $true
                        }
                    }
                }
            }
        }
    }
    catch {
        Write-Warning "Could not fetch automation rules via REST API: $_"
    }

    # Step 3: Analyze referenced tables in enabled rules
    $referencedTables = [System.Collections.Generic.HashSet[string]]::new()
    $enabledCount = 0
    foreach ($rule in $alertRules) {
        $ruleProps = if ($rule.PSObject.Properties['properties']) { $rule.properties } else { $rule }
        if (-not $ruleProps) { continue }

        $isEnabled = $false
        if ($ruleProps.PSObject.Properties['enabled']) {
            $isEnabled = [bool]$ruleProps.enabled
        }
        elseif ($ruleProps.PSObject.Properties['state']) {
            $isEnabled = ($ruleProps.state -eq 'Enabled')
        }

        if ($isEnabled) {
            $enabledCount++
            $query = if ($ruleProps.PSObject.Properties['query']) { [string]$ruleProps.query } else { $null }
            if ($query) {
                $words = [regex]::Matches($query, '\b[A-Za-z0-9_]{3,}\b')
                foreach ($w in $words) {
                    [void]$referencedTables.Add($w.Value.ToLowerInvariant())
                }
            }

            # Account for Microsoft Security incident creation rules without KQL queries
            if ($ruleProps.PSObject.Properties['productFilter']) {
                $pFilter = [string]$ruleProps.productFilter
                if ($pFilter -like '*Endpoint*' -or $pFilter -like '*Defender*') {
                    [void]$referencedTables.Add('deviceprocessevents')
                    [void]$referencedTables.Add('devicenetworkevents')
                    [void]$referencedTables.Add('devicefileevents')
                    [void]$referencedTables.Add('deviceevents')
                }
                elseif ($pFilter -like '*Identity*' -or $pFilter -like '*AAD*' -or $pFilter -like '*Entra*') {
                    [void]$referencedTables.Add('signinlogs')
                    [void]$referencedTables.Add('aadserviceprincipalriskevents')
                    [void]$referencedTables.Add('aaduserconvergenceriskevents')
                }
            }
        }
    }

    # Step 4: Identify unmonitored tables with active ingestion
    $unmonitored = @()
    $highGaps = @()
    if ($Tables) {
        foreach ($t in $Tables) {
            $tname = if ($t.TableName) { [string]$t.TableName } else { [string]$t }
            $mb = if ($t.IngestionMB7d) { [double]$t.IngestionMB7d } else { 0.0 }
            if ($mb -gt 0 -and (-not $referencedTables.Contains($tname.ToLowerInvariant()))) {
                $unmonitored += [PSCustomObject]@{
                    TableName     = $tname
                    Domain        = if ($t.Domain) { $t.Domain } else { 'Unknown' }
                    IngestionMB7d = $mb
                    Risk          = 'High Blindspot'
                }
                $highGaps += "Unmonitored source: '$tname' is actively ingesting $($mb.ToString('F1')) MB/7d without detection rules."
            }
        }
    }

    $unactioned = $enabledCount -gt 0 -and (-not $hasPlaybooks)
    if ($unactioned) {
        $highGaps += "No incident notification playbooks configured: Alert rules create incidents, but no automation rules trigger notifications."
    }

    return [PSCustomObject]@{
        TotalAlertRules            = $alertRules.Count
        EnabledAlertRules          = $enabledCount
        TotalAutomationRules       = $autoRules.Count
        HasActivePlaybooks         = $hasPlaybooks
        UnactionedIncidentsWarning = $unactioned
        UnmonitoredSources         = $unmonitored
        HighPriorityGaps           = $highGaps
        RecommendedPlaybooks       = @(
            [PSCustomObject]@{ Name = 'Send-Incident-Email-Notification'; Type = 'Logic App Playbook'; Action = 'Email SOC on High/Med incidents' },
            [PSCustomObject]@{ Name = 'Post-Incident-Teams-Webhook'; Type = 'Logic App Playbook'; Action = 'Post incident card to Teams/Slack' },
            [PSCustomObject]@{ Name = 'Create-ITSM-ServiceNow-Incident'; Type = 'Logic App Playbook'; Action = 'Open ServiceNow ticket on incident creation' }
        )
    }
}
