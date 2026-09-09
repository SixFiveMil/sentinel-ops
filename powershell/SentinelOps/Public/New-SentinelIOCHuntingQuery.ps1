function New-SentinelIOCHuntingQuery {
    <#
    .SYNOPSIS
        Generates targeted KQL threat hunting queries matched to tables actively present in the workspace.
    .DESCRIPTION
        Takes available tables (e.g. from Get-SentinelSchema) and compiles production-ready KQL queries
        joining ThreatIntelligenceIndicator with target telemetry tables (e.g. CommonSecurityLog, DnsEvents, DeviceProcessEvents).
    .PARAMETER Tables
        List of table names or PSCustomObjects output by Get-SentinelSchema.
    .PARAMETER IOCTypes
        List of IOC types to generate hunting queries for.
    .PARAMETER LookbackDays
        Query time window in days.
    .EXAMPLE
        Get-SentinelSchema -Demo | New-SentinelIOCHuntingQuery -LookbackDays 14
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [psobject[]]$Tables,

        [Parameter(Mandatory = $false)]
        [string[]]$IOCTypes = @('ipv4-addr', 'domain-name', 'url', 'file-sha256'),

        [Parameter(Mandatory = $false)]
        [int]$LookbackDays = 7
    )

    begin {
        $tableList = [System.Collections.Generic.List[string]]::new()
    }

    process {
        foreach ($item in $Tables) {
            if ($item -is [string]) {
                $tableList.Add($item.ToLowerInvariant())
            }
            elseif ($item.TableName) {
                $tableList.Add($item.TableName.ToString().ToLowerInvariant())
            }
        }
    }

    end {
        $queries = @()

        # 1. IP Matching Targets
        if ($IOCTypes -contains 'ipv4-addr') {
            if ($tableList.Contains('commonsecuritylog')) {
                $q = @"
// Match IP IOCs against CommonSecurityLog.DestinationIP
let lookback = ${LookbackDays}d;
let ip_iocs = ThreatIntelligenceIndicator
| where TimeGenerated >= ago(lookback)
| where Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())
| summarize arg_max(TimeGenerated, *) by IndicatorId
| extend IOC_IP = coalesce(NetworkIP, NetworkDestinationIP, NetworkSourceIP)
| where isnotempty(IOC_IP)
| project IndicatorId, IOC_IP, ThreatType, ConfidenceScore, Description;
CommonSecurityLog
| where TimeGenerated >= ago(lookback)
| where isnotempty(DestinationIP)
| join kind=inner (ip_iocs) on `$left.DestinationIP == `$right.IOC_IP
| project TimeGenerated, DestinationIP, ThreatType, ConfidenceScore, Description
"@
                $queries += [PSCustomObject]@{
                    IOCType      = 'ipv4-addr'
                    Table        = 'CommonSecurityLog'
                    TargetColumn = 'DestinationIP'
                    Description  = 'Firewall/Proxy outbound connection destinations'
                    KqlQuery     = $q
                }
            }

            if ($tableList.Contains('signinlogs')) {
                $q = @"
// Match IP IOCs against SigninLogs.IPAddress
let lookback = ${LookbackDays}d;
let ip_iocs = ThreatIntelligenceIndicator
| where TimeGenerated >= ago(lookback)
| where Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())
| summarize arg_max(TimeGenerated, *) by IndicatorId
| extend IOC_IP = coalesce(NetworkIP, NetworkDestinationIP, NetworkSourceIP)
| where isnotempty(IOC_IP)
| project IndicatorId, IOC_IP, ThreatType, ConfidenceScore, Description;
SigninLogs
| where TimeGenerated >= ago(lookback)
| where isnotempty(IPAddress)
| join kind=inner (ip_iocs) on `$left.IPAddress == `$right.IOC_IP
| project TimeGenerated, IPAddress, ThreatType, ConfidenceScore, Description
"@
                $queries += [PSCustomObject]@{
                    IOCType      = 'ipv4-addr'
                    Table        = 'SigninLogs'
                    TargetColumn = 'IPAddress'
                    Description  = 'Entra ID sign-in source IP addresses'
                    KqlQuery     = $q
                }
            }
        }

        # 2. Domain Matching Targets
        if ($IOCTypes -contains 'domain-name') {
            if ($tableList.Contains('dnsevents')) {
                $q = @"
// Match Domain IOCs against DnsEvents.QueryName
let lookback = ${LookbackDays}d;
let domain_iocs = ThreatIntelligenceIndicator
| where TimeGenerated >= ago(lookback)
| where Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())
| summarize arg_max(TimeGenerated, *) by IndicatorId
| where isnotempty(DomainName)
| project IndicatorId, IOC_Domain=tolower(DomainName), ThreatType, ConfidenceScore, Description;
DnsEvents
| where TimeGenerated >= ago(lookback)
| extend TargetDomain = tolower(QueryName)
| where isnotempty(TargetDomain)
| join kind=inner (domain_iocs) on `$left.TargetDomain == `$right.IOC_Domain
| project TimeGenerated, TargetDomain, ThreatType, ConfidenceScore, Description
"@
                $queries += [PSCustomObject]@{
                    IOCType      = 'domain-name'
                    Table        = 'DnsEvents'
                    TargetColumn = 'QueryName'
                    Description  = 'Windows DNS query names'
                    KqlQuery     = $q
                }
            }
        }

        # 3. URL Matching Targets
        if ($IOCTypes -contains 'url') {
            if ($tableList.Contains('commonsecuritylog')) {
                $q = @"
// Match URL IOCs against CommonSecurityLog.RequestURL
let lookback = ${LookbackDays}d;
let url_iocs = ThreatIntelligenceIndicator
| where TimeGenerated >= ago(lookback)
| where Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())
| summarize arg_max(TimeGenerated, *) by IndicatorId
| where isnotempty(Url)
| project IndicatorId, IOC_Url=tolower(Url), ThreatType, ConfidenceScore, Description;
CommonSecurityLog
| where TimeGenerated >= ago(lookback)
| extend TargetUrl = tolower(RequestURL)
| where isnotempty(TargetUrl)
| join kind=inner (url_iocs) on `$left.TargetUrl == `$right.IOC_Url
| project TimeGenerated, TargetUrl, ThreatType, ConfidenceScore, Description
"@
                $queries += [PSCustomObject]@{
                    IOCType      = 'url'
                    Table        = 'CommonSecurityLog'
                    TargetColumn = 'RequestURL'
                    Description  = 'Proxy / Web security gateway request URLs'
                    KqlQuery     = $q
                }
            }
        }

        # 4. File Hash Matching Targets
        if ($IOCTypes -contains 'file-sha256') {
            if ($tableList.Contains('deviceprocessevents')) {
                $q = @"
// Match SHA256 Hash IOCs against DeviceProcessEvents.SHA256
let lookback = ${LookbackDays}d;
let hash_iocs = ThreatIntelligenceIndicator
| where TimeGenerated >= ago(lookback)
| where Active == true and (isnull(ExpirationDateTime) or ExpirationDateTime > now())
| summarize arg_max(TimeGenerated, *) by IndicatorId
| where isnotempty(FileHashValue)
| project IndicatorId, IOC_Hash=tolower(FileHashValue), ThreatType, ConfidenceScore, Description;
DeviceProcessEvents
| where TimeGenerated >= ago(lookback)
| extend TargetHash = tolower(SHA256)
| where isnotempty(TargetHash)
| join kind=inner (hash_iocs) on `$left.TargetHash == `$right.IOC_Hash
| project TimeGenerated, TargetHash, ThreatType, ConfidenceScore, Description
"@
                $queries += [PSCustomObject]@{
                    IOCType      = 'file-sha256'
                    Table        = 'DeviceProcessEvents'
                    TargetColumn = 'SHA256'
                    Description  = 'Endpoint process execution binary SHA256 hashes'
                    KqlQuery     = $q
                }
            }
        }

        return $queries
    }
}
