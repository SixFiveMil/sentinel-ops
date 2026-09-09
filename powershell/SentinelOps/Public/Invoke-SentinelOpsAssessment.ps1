function Invoke-SentinelOpsAssessment {
    <#
    .SYNOPSIS
        Executes a comprehensive, 3-pillar Microsoft Sentinel operational assessment.
    .DESCRIPTION
        Runs Schema Discovery (Pillar 1), Threat Intelligence IOC Profiling & Hunting Generation (Pillar 2),
        and Notification & Alert Gap Analysis (Pillar 3). Produces pipeline objects and exports sanitized reports.
    .PARAMETER WorkspaceId
        Log Analytics Workspace Customer ID (GUID).
    .PARAMETER SubscriptionId
        Azure Subscription ID.
    .PARAMETER ResourceGroupName
        Resource Group name containing Sentinel workspace.
    .PARAMETER WorkspaceName
        Workspace name.
    .PARAMETER Sanitize
        Deterministically masks Subscription IDs, Workspace IDs, and emails.
    .PARAMETER Demo
        Generates simulated enterprise assessment for testing without Azure access.
    .PARAMETER OutputDir
        Directory to save generated reports (default: output).
    .EXAMPLE
        Invoke-SentinelOpsAssessment -Demo -Sanitize
    #>
    [CmdletBinding(DefaultParameterSetName = 'Live')]
    param(
        [Parameter(Mandatory = $false, ParameterSetName = 'Live')]
        [string]$WorkspaceId,

        [Parameter(Mandatory = $false, ParameterSetName = 'Live')]
        [string]$SubscriptionId,

        [Parameter(Mandatory = $false, ParameterSetName = 'Live')]
        [string]$ResourceGroupName,

        [Parameter(Mandatory = $false, ParameterSetName = 'Live')]
        [string]$WorkspaceName,

        [Parameter(Mandatory = $false)]
        [switch]$Sanitize,

        [Parameter(Mandatory = $true, ParameterSetName = 'Demo')]
        [switch]$Demo,

        [Parameter(Mandatory = $false)]
        [string]$OutputDir = 'output',

        [Parameter(Mandatory = $false)]
        [int]$LookbackDays = 7,

        [Parameter(Mandatory = $false)]
        [string]$BearerToken
    )

    Write-Host "======================================================================" -ForegroundColor Cyan
    Write-Host "  Microsoft Sentinel Operational Assessment (PowerShell)" -ForegroundColor Cyan
    Write-Host "======================================================================" -ForegroundColor Cyan

    # Auto-resolve Workspace Hierarchy if not running in Demo mode
    if (-not $Demo) {
        $resolved = Resolve-SentinelWorkspace `
            -WorkspaceId $WorkspaceId `
            -SubscriptionId $SubscriptionId `
            -ResourceGroupName $ResourceGroupName `
            -WorkspaceName $WorkspaceName `
            -BearerToken $BearerToken

        if ($resolved) {
            if ($resolved.WorkspaceId) { $WorkspaceId = $resolved.WorkspaceId }
            if ($resolved.SubscriptionId) { $SubscriptionId = $resolved.SubscriptionId }
            if ($resolved.ResourceGroupName) { $ResourceGroupName = $resolved.ResourceGroupName }
            if ($resolved.WorkspaceName) { $WorkspaceName = $resolved.WorkspaceName }

            if ($WorkspaceName) {
                Write-Host "Target Workspace: $WorkspaceName (Resource Group: $ResourceGroupName, Sub: $SubscriptionId)" -ForegroundColor DarkCyan
            }
        }
    }

    # Pillar 1: Schema & Data Sources
    Write-Host "[1/3] Assessing Schemas and Data Connectors..." -ForegroundColor Yellow
    $schema = if ($Demo) {
        Get-SentinelSchema -Demo
    }
    else {
        Get-SentinelSchema `
            -WorkspaceId $WorkspaceId `
            -SubscriptionId $SubscriptionId `
            -ResourceGroupName $ResourceGroupName `
            -WorkspaceName $WorkspaceName `
            -BearerToken $BearerToken
    }
    Write-Host "      Discovered $($schema.Count) tables ($(($schema | Where-Object { $_.IngestionMB7d -gt 0 }).Count) actively ingesting)." -ForegroundColor Green

    # Pillar 2: Threat Intelligence & IOC Hunting
    Write-Host "[2/3] Profiling Threat Intelligence and Compiling Hunting Queries..." -ForegroundColor Yellow
    $ioc = if ($Demo) {
        Get-SentinelIOCPosture -Demo
    }
    else {
        Get-SentinelIOCPosture `
            -WorkspaceId $WorkspaceId `
            -SubscriptionId $SubscriptionId `
            -ResourceGroupName $ResourceGroupName `
            -WorkspaceName $WorkspaceName `
            -BearerToken $BearerToken
    }
    $huntingQueries = New-SentinelIOCHuntingQuery -Tables $schema -LookbackDays $LookbackDays
    Write-Host "      Profiled $($ioc.TotalIndicators) indicators. Generated $($huntingQueries.Count) targeted hunting queries." -ForegroundColor Green

    # Pillar 3: Notification & Alert Gaps
    Write-Host "[3/3] Analyzing Alert Rules, Automation Playbooks, and Gaps..." -ForegroundColor Yellow
    $gaps = if ($Demo) {
        Get-SentinelNotificationGap -Demo
    }
    else {
        Get-SentinelNotificationGap `
            -Tables $schema `
            -WorkspaceId $WorkspaceId `
            -SubscriptionId $SubscriptionId `
            -ResourceGroupName $ResourceGroupName `
            -WorkspaceName $WorkspaceName `
            -BearerToken $BearerToken
    }
    Write-Host "      Found $($gaps.UnmonitoredSources.Count) unmonitored active data sources." -ForegroundColor Green

    # Report Export
    $timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmss')
    $reportFileName = "sentinel_assessment_ps_$timestamp.md"
    $reportPath = Join-Path -Path $OutputDir -ChildPath $reportFileName

    $wsName = if ($WorkspaceName) { $WorkspaceName } else { 'sec-ops-workspace' }
    $wsId = if ($WorkspaceId) { $WorkspaceId } else { '00000000-1111-2222-3333-444444444444' }
    $subId = if ($SubscriptionId) { $SubscriptionId } else { '99999999-8888-7777-6666-555555555555' }
    $rgName = if ($ResourceGroupName) { $ResourceGroupName } else { 'rg-sentinel' }

    $formatParams = @{
        SchemaReport      = $schema
        IOCPosture        = $ioc
        HuntingQueries    = $huntingQueries
        NotificationGap   = $gaps
        WorkspaceName     = $wsName
        WorkspaceId       = $wsId
        SubscriptionId    = $subId
        ResourceGroupName = $rgName
        OutputPath        = $reportPath
    }
    if ($Sanitize) {
        $formatParams['Sanitize'] = $true
    }

    [void](Format-SentinelReport @formatParams)

    Write-Host "`nReport saved to: $reportPath" -ForegroundColor Cyan
    Write-Host "Assessment completed successfully.`n" -ForegroundColor Green

    # Return rich composite object to pipeline
    return [PSCustomObject]@{
        GeneratedAt        = (Get-Date).ToUniversalTime()
        WorkspaceName      = $wsName
        TableCount         = $schema.Count
        ActiveTableCount   = ($schema | Where-Object { $_.IngestionMB7d -gt 0 }).Count
        TotalIndicators    = $ioc.TotalIndicators
        HuntingQueryCount  = $huntingQueries.Count
        UnmonitoredSources = $gaps.UnmonitoredSources.Count
        ReportPath         = $reportPath
        Schema             = $schema
        IOCPosture         = $ioc
        HuntingQueries     = $huntingQueries
        NotificationGaps   = $gaps
    }
}
