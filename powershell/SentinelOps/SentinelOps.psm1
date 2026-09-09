# ==============================================================================
# SentinelOps PowerShell Module Loader
# Cross-platform: Windows PowerShell 5.1 & PowerShell 7+
# ==============================================================================

Set-StrictMode -Version Latest

$moduleRoot = $PSScriptRoot

# 1. Dot-source Private helper scripts
$privatePath = Join-Path -Path $moduleRoot -ChildPath 'Private'
if (Test-Path -Path $privatePath) {
    Get-ChildItem -Path $privatePath -Filter '*.ps1' -File | ForEach-Object {
        $item = $_
        try {
            . $item.FullName
        }
        catch {
            Write-Error "Failed to load private helper '$($item.Name)': $_"
        }
    }
}

# 2. Dot-source Public function scripts
$publicPath = Join-Path -Path $moduleRoot -ChildPath 'Public'
if (Test-Path -Path $publicPath) {
    Get-ChildItem -Path $publicPath -Filter '*.ps1' -File | ForEach-Object {
        $item = $_
        try {
            . $item.FullName
        }
        catch {
            Write-Error "Failed to load public function '$($item.Name)': $_"
        }
    }
}

# 3. Export Public functions
Export-ModuleMember -Function @(
    'Get-SentinelSchema',
    'Get-SentinelIOCPosture',
    'New-SentinelIOCHuntingQuery',
    'Get-SentinelNotificationGap',
    'Invoke-SentinelOpsAssessment',
    'Format-SentinelReport'
)
