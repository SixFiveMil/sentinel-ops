# ==============================================================================
# SentinelOps PowerShell Automated Test Runner
# ==============================================================================

$ErrorActionPreference = 'Stop'
$testDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$moduleDir = Split-Path -Parent $testDir
$manifestPath = Join-Path -Path $moduleDir -ChildPath 'SentinelOps.psd1'

$passed = 0
$failed = 0

function Assert-Test {
    param(
        [string]$Name,
        [scriptblock]$TestBlock
    )
    Write-Host -NoNewline "Running test: $Name ... "
    try {
        & $TestBlock
        Write-Host "PASS" -ForegroundColor Green
        $script:passed++
    }
    catch {
        Write-Host "FAIL: $_" -ForegroundColor Red
        $script:failed++
    }
}

Write-Host "======================================================================"
Write-Host "  SentinelOps PowerShell Module Test Suite"
Write-Host "======================================================================`n"

# Test 1: Validate Module Manifest
Assert-Test "Module Manifest Syntax and Metadata" {
    $manifest = Test-ModuleManifest -Path $manifestPath
    if ($manifest.Name -ne 'SentinelOps') { throw "Manifest Name was '$($manifest.Name)'" }
    if ($manifest.Version -ne [version]'0.1.0') { throw "Manifest Version mismatch" }
}

# Test 2: Import Module
Assert-Test "Import-Module -Force" {
    Import-Module $manifestPath -Force
    $cmds = Get-Command -Module SentinelOps
    if ($cmds.Count -lt 6) { throw "Expected at least 6 exported commands, found $($cmds.Count)" }
}

# Test 3: Get-SentinelSchema -Demo
Assert-Test "Get-SentinelSchema -Demo" {
    $tables = Get-SentinelSchema -Demo
    if ($tables.Count -lt 5) { throw "Expected at least 5 demo tables, got $($tables.Count)" }
    $csl = $tables | Where-Object { $_.TableName -eq 'CommonSecurityLog' }
    if (-not $csl) { throw "CommonSecurityLog missing from demo schema" }
    if ($csl.Domain -ne 'Network') { throw "Expected Network domain for CommonSecurityLog" }
}

# Test 4: Get-SentinelIOCPosture -Demo
Assert-Test "Get-SentinelIOCPosture -Demo" {
    $ioc = Get-SentinelIOCPosture -Demo
    if ($ioc.TotalIndicators -ne 5420) { throw "Expected 5420 indicators, got $($ioc.TotalIndicators)" }
    if (-not $ioc.ByType.Contains('ipv4-addr')) { throw "Missing ipv4-addr in ByType" }
}

# Test 5: New-SentinelIOCHuntingQuery Pipeline
Assert-Test "New-SentinelIOCHuntingQuery via Pipeline" {
    $queries = Get-SentinelSchema -Demo | New-SentinelIOCHuntingQuery -LookbackDays 10
    if ($queries.Count -lt 4) { throw "Expected at least 4 generated queries, got $($queries.Count)" }
    $ipQuery = $queries | Where-Object { $_.Table -eq 'CommonSecurityLog' -and $_.IOCType -eq 'ipv4-addr' }
    if (-not $ipQuery) { throw "Missing CommonSecurityLog IP query" }
    if ($ipQuery.KqlQuery -notmatch 'CommonSecurityLog') { throw "Generated KQL missing target table" }
}

# Test 6: Get-SentinelNotificationGap -Demo
Assert-Test "Get-SentinelNotificationGap -Demo" {
    $gap = Get-SentinelNotificationGap -Demo
    if (-not $gap.UnactionedIncidentsWarning) { throw "Expected UnactionedIncidentsWarning to be true" }
    if ($gap.UnmonitoredSources.Count -lt 3) { throw "Expected unmonitored sources in demo" }
}

# Test 7: Format-SentinelReport -Sanitize
Assert-Test "Format-SentinelReport -Sanitize" {
    $demoTables = Get-SentinelSchema -Demo
    $report = Format-SentinelReport -SchemaReport $demoTables -WorkspaceId '12345678-1234-1234-1234-123456789abc' -Sanitize
    if ($report -match '12345678-1234-1234-1234-123456789abc') { throw "Raw GUID leaked in sanitized report" }
    if ($report -notmatch 'WORKSPACE-001') { throw "Expected aliased WORKSPACE-001 in report" }
}

# Test 8: Invoke-SentinelOpsAssessment -Demo -Sanitize
Assert-Test "Invoke-SentinelOpsAssessment -Demo -Sanitize" {
    $result = Invoke-SentinelOpsAssessment -Demo -Sanitize
    if (-not $result.ReportPath) { throw "Missing ReportPath" }
    if (-not (Test-Path -Path $result.ReportPath)) { throw "Generated report file does not exist" }
}

# Test 9: SecureString Bearer Token Unpacking
Assert-Test "SecureString Bearer Token Unpacking" {
    $dummySecure = ConvertTo-SecureString "mock_jwt_token_12345" -AsPlainText -Force
    $hdr = & (Get-Module SentinelOps) { Get-AzAuthHeader -BearerToken $args[0] } $dummySecure
    if ($hdr['Authorization'] -ne 'Bearer mock_jwt_token_12345') {
        throw "Failed to unpack SecureString. Got: $($hdr['Authorization'])"
    }
}

# Test 10: Resolve-SentinelWorkspace Hierarchy Resolution
Assert-Test "Resolve-SentinelWorkspace Direct & Fallback" {
    $resolved = & (Get-Module SentinelOps) {
        Resolve-SentinelWorkspace `
            -WorkspaceId "mock-cust-id-123" `
            -SubscriptionId "sub-123" `
            -ResourceGroupName "rg-sentinel" `
            -WorkspaceName "ws-sentinel"
    }
    if ($resolved.WorkspaceId -ne "mock-cust-id-123") { throw "Failed to retain WorkspaceId" }
    if ($resolved.WorkspaceName -ne "ws-sentinel") { throw "Failed to retain WorkspaceName" }
    if ($resolved.ResourceGroupName -ne "rg-sentinel") { throw "Failed to retain ResourceGroupName" }
    if ($resolved.SubscriptionId -ne "sub-123") { throw "Failed to retain SubscriptionId" }
}

# Test 11: Alert Rules without Query Property (Fusion / IncidentCreation)
Assert-Test "Heterogeneous Alert Rules Resilience (Fusion / ML / Incident Creation)" {
    $mockRules = @(
        [PSCustomObject]@{
            name = 'rule-fusion'
            properties = [PSCustomObject]@{
                enabled = $true
                displayName = 'Advanced Multistage Attack Detection'
                alertRuleTemplateName = 'f97a5...-fusion'
            }
        },
        [PSCustomObject]@{
            name = 'rule-defender'
            properties = [PSCustomObject]@{
                enabled = $true
                displayName = 'Create incidents based on Microsoft Defender for Endpoint'
                productFilter = 'Microsoft Defender for Endpoint'
            }
        },
        [PSCustomObject]@{
            name = 'rule-scheduled'
            properties = [PSCustomObject]@{
                enabled = $true
                query = 'SigninLogs | where ResultType != 0'
            }
        }
    )

    $refTables = [System.Collections.Generic.HashSet[string]]::new()
    $enabledCount = 0
    foreach ($rule in $mockRules) {
        $ruleProps = if ($rule.PSObject.Properties['properties']) { $rule.properties } else { $rule }
        if (-not $ruleProps) { continue }
        $isEnabled = $false
        if ($ruleProps.PSObject.Properties['enabled']) {
            $isEnabled = [bool]$ruleProps.enabled
        }
        if ($isEnabled) {
            $enabledCount++
            $query = if ($ruleProps.PSObject.Properties['query']) { [string]$ruleProps.query } else { $null }
            if ($query) {
                $words = [regex]::Matches($query, '\b[A-Za-z0-9_]{3,}\b')
                foreach ($w in $words) {
                    [void]$refTables.Add($w.Value.ToLowerInvariant())
                }
            }
            if ($ruleProps.PSObject.Properties['productFilter']) {
                [void]$refTables.Add('deviceprocessevents')
            }
        }
    }

    if ($enabledCount -ne 3) { throw "Expected 3 enabled rules, got $enabledCount" }
    if (-not $refTables.Contains('signinlogs')) { throw "Missing signinlogs table" }
    if (-not $refTables.Contains('deviceprocessevents')) { throw "Missing deviceprocessevents table" }
}

Write-Host "`n======================================================================"
Write-Host "  Test Summary: $passed Passed, $failed Failed"
Write-Host "======================================================================`n"

if ($failed -gt 0) {
    exit 1
}
