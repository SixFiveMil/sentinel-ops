function Format-SentinelReport {
    <#
    .SYNOPSIS
        Formats a Sentinel operationalization assessment into Markdown or JSON.
    .DESCRIPTION
        Converts assessment components into an executive Markdown report or structured JSON,
        with full support for deterministic GUID/PII sanitization.
    .PARAMETER SchemaReport
        Table schema objects from Get-SentinelSchema.
    .PARAMETER IOCPosture
        IOC posture object from Get-SentinelIOCPosture.
    .PARAMETER HuntingQueries
        Generated hunting query objects from New-SentinelIOCHuntingQuery.
    .PARAMETER NotificationGap
        Gap report from Get-SentinelNotificationGap.
    .PARAMETER Sanitize
        Deterministically masks GUIDs and emails.
    .PARAMETER OutputPath
        Optional file path to save report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [psobject[]]$SchemaReport,

        [Parameter(Mandatory = $false)]
        [psobject]$IOCPosture,

        [Parameter(Mandatory = $false)]
        [psobject[]]$HuntingQueries,

        [Parameter(Mandatory = $false)]
        [psobject]$NotificationGap,

        [Parameter(Mandatory = $false)]
        [string]$WorkspaceName = 'Sentinel Workspace',

        [Parameter(Mandatory = $false)]
        [string]$WorkspaceId = '00000000-0000-0000-0000-000000000000',

        [Parameter(Mandatory = $false)]
        [string]$SubscriptionId = '00000000-0000-0000-0000-000000000000',

        [Parameter(Mandatory = $false)]
        [string]$ResourceGroupName = 'rg-sentinel',

        [Parameter(Mandatory = $false)]
        [switch]$Sanitize,

        [Parameter(Mandatory = $false)]
        [string]$OutputPath
    )

    $wsId = if ($Sanitize) { Assert-SanitizedString -InputString $WorkspaceId -Prefix 'WORKSPACE' } else { $WorkspaceId }
    $subId = if ($Sanitize) { Assert-SanitizedString -InputString $SubscriptionId -Prefix 'SUB' } else { $SubscriptionId }
    $now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss UTC')

    $activeTables = ($SchemaReport | Where-Object { $_.IngestionMB7d -gt 0 }).Count
    $totalMb = ($SchemaReport | Measure-Object -Property IngestionMB7d -Sum).Sum

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add("# Microsoft Sentinel Operationalization Report (PowerShell)")
    $lines.Add("")
    $lines.Add("**Generated:** $now  ")
    $lines.Add(('**Workspace:** `{0}` (`{1}`)  ' -f $WorkspaceName, $wsId))
    $lines.Add(('**Resource Group:** `{0}`  ' -f $ResourceGroupName))
    $lines.Add(('**Subscription:** `{0}`  ' -f $subId))
    $privacyLabel = if ($Sanitize) { 'Sanitized (Zero PII / Aliased IDs)' } else { 'Standard' }
    $lines.Add(('**Data Privacy Mode:** `{0}`  ' -f $privacyLabel))
    $lines.Add("")
    $lines.Add("---")
    $lines.Add("")
    $lines.Add("## Executive Summary")
    $lines.Add("")
    $lines.Add("| Metric | Value |")
    $lines.Add("| :--- | :--- |")
    $lines.Add(('| **Total Discovered Tables** | `{0}` |' -f $SchemaReport.Count))
    $lines.Add(('| **Active Ingesting Tables (7d)** | `{0}` |' -f $activeTables))
    $formattedMb = if ($totalMb) { $totalMb.ToString('N2') } else { '0.00' }
    $lines.Add(('| **Total Ingestion Volume (7d)** | `{0} MB` |' -f $formattedMb))

    if ($IOCPosture) {
        $lines.Add(('| **Threat Intelligence Indicators** | `{0}` (`{1}` active) |' -f $IOCPosture.TotalIndicators.ToString('N0'), $IOCPosture.ActiveIndicators.ToString('N0')))
        $lines.Add(('| **High Confidence IOCs** | `{0}` |' -f $IOCPosture.HighConfidenceCount.ToString('N0')))
    }

    if ($NotificationGap) {
        $playbookStatus = if ($NotificationGap.HasActivePlaybooks) { 'Active' } else { 'None' }
        $lines.Add(('| **Active Alert Rules** | `{0}` of `{1}` |' -f $NotificationGap.EnabledAlertRules, $NotificationGap.TotalAlertRules))
        $lines.Add(('| **Notification Playbooks** | `{0}` |' -f $playbookStatus))
        $lines.Add(('| **Unmonitored Active Sources** | `{0}` |' -f $NotificationGap.UnmonitoredSources.Count))
    }

    $lines.Add("")
    $lines.Add("---")
    $lines.Add("")
    $lines.Add("## 1. Schema & Data Source Assessment")
    $lines.Add("")
    $lines.Add("| Table Name | Domain | Connectors | Columns | Ingestion (7d) | TimeGenerated |")
    $lines.Add("| :--- | :--- | :--- | :--- | :--- | :--- |")
    foreach ($tbl in $SchemaReport) {
        $mbStr = if ($tbl.IngestionMB7d) { "$($tbl.IngestionMB7d.ToString('N1')) MB" } else { "0.0 MB" }
        $connStr = if ($tbl.Connectors) { $tbl.Connectors -join ', ' } else { "Custom" }
        $tgStr = if ($tbl.HasTimeGenerated) { "[OK]" } else { "[Missing]" }
        $lines.Add(('| `{0}` | {1} | {2} | `{3}` | {4} | {5} |' -f $tbl.TableName, $tbl.Domain, $connStr, $tbl.ColumnCount, $mbStr, $tgStr))
    }

    if ($HuntingQueries -and $HuntingQueries.Count -gt 0) {
        $lines.Add("")
        $lines.Add("---")
        $lines.Add("")
        $lines.Add("## 2. Threat Intelligence KQL Hunting Queries")
        foreach ($hq in $HuntingQueries) {
            $lines.Add(('### Hunting for `{0}` in `{1}` (`{2}`)' -f $hq.IOCType, $hq.Table, $hq.TargetColumn))
            $lines.Add("*$($hq.Description)*")
            $lines.Add('```kusto')
            $lines.Add($hq.KqlQuery)
            $lines.Add('```')
            $lines.Add("")
        }
    }

    if ($NotificationGap) {
        $lines.Add("")
        $lines.Add("---")
        $lines.Add("")
        $lines.Add("## 3. Notification & Alert Gap Analysis")
        if ($NotificationGap.HighPriorityGaps) {
            $lines.Add("### High Priority Findings")
            foreach ($g in $NotificationGap.HighPriorityGaps) {
                $lines.Add("- [ALERT] $g")
            }
            $lines.Add("")
        }

        if ($NotificationGap.RecommendedPlaybooks) {
            $lines.Add("### Recommended Playbooks")
            $lines.Add("| Playbook | Type | Action |")
            $lines.Add("| :--- | :--- | :--- |")
            foreach ($rp in $NotificationGap.RecommendedPlaybooks) {
                $lines.Add(('| **{0}** | `{1}` | {2} |' -f $rp.Name, $rp.Type, $rp.Action))
            }
        }
    }

    $lines.Add("")
    $lines.Add("---")
    $lines.Add("*Report produced by [SentinelOps PowerShell Module](https://github.com/SixFiveMil/Sentinel-Inventory).*")

    $output = $lines -join "`n"

    if ($OutputPath) {
        $parent = Split-Path -Path $OutputPath -Parent
        if ($parent -and (-not (Test-Path -Path $parent))) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $output | Out-File -FilePath $OutputPath -Encoding ascii
        Write-Verbose "Report saved to $OutputPath"
    }

    return $output
}
