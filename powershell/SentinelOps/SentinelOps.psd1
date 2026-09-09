@{
    # Script module or binary module file associated with this manifest.
    RootModule = 'SentinelOps.psm1'

    # Version number of this module.
    ModuleVersion = '0.1.0'

    # Supported PSEditions
    CompatiblePSEditions = @('Desktop', 'Core')

    # ID used to uniquely identify this module
    GUID = 'a1f7d542-8e3b-419b-9c2b-e7b8c3d9a1e0'

    # Author of this module
    Author = 'SixFiveMil'

    # Company or vendor of this module
    CompanyName = 'Community'

    # Copyright statement for this module
    Copyright = '(c) 2026 SixFiveMil. MIT License.'

    # Description of the functionality provided by this module
    Description = 'Cross-platform PowerShell module to operationalize schemas, threat intelligence IOCs, and notifications in Microsoft Sentinel.'

    # Minimum version of the PowerShell engine required by this module
    PowerShellVersion = '5.1'

    # Functions to export from this module
    FunctionsToExport = @(
        'Get-SentinelSchema',
        'Get-SentinelIOCPosture',
        'New-SentinelIOCHuntingQuery',
        'Get-SentinelNotificationGap',
        'Invoke-SentinelOpsAssessment',
        'Format-SentinelReport'
    )

    # Cmdlets to export from this module
    CmdletsToExport = @()

    # Variables to export from this module
    VariablesToExport = @()

    # Aliases to export from this module
    AliasesToExport = @()

    # Private data to pass to the module specified in RootModule
    PrivateData = @{
        PSData = @{
            Tags = @('MicrosoftSentinel', 'Security', 'Azure', 'SecOps', 'ThreatIntelligence', 'KQL', 'Hunting')
            ProjectUri = 'https://github.com/SixFiveMil/Sentinel-Inventory'
            LicenseUri = 'https://github.com/SixFiveMil/Sentinel-Inventory/blob/main/LICENSE'
        }
    }
}
