# Persistent session map for deterministic masking in PowerShell
$script:GuidMap = @{}
$script:MaskCounter = @{
    'SUB'       = 1
    'TENANT'    = 1
    'WORKSPACE' = 1
    'ID'        = 1
}

function Assert-SanitizedString {
    [CmdletBinding()]
    param(
        [string]$InputString,
        [string]$Prefix = 'ID'
    )

    if ([string]::IsNullOrWhiteSpace($InputString)) {
        return ''
    }

    $clean = $InputString.Trim().ToLowerInvariant()
    $guidPattern = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'

    if ($clean -match $guidPattern) {
        if (-not $script:GuidMap.ContainsKey($clean)) {
            $prefixKey = $Prefix.ToUpper()
            $count = if ($script:MaskCounter.ContainsKey($prefixKey)) { $script:MaskCounter[$prefixKey] } else { 1 }
            $script:MaskCounter[$prefixKey] = $count + 1
            $script:GuidMap[$clean] = '{0}-{1:d3}' -f @($prefixKey, [int]$count)
        }
        return $script:GuidMap[$clean]
    }

    # Mask email addresses
    $emailPattern = '\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b'
    if ($InputString -match $emailPattern) {
        $InputString = [regex]::Replace($InputString, $emailPattern, {
            param($m)
            $parts = $m.Value.Split('@')
            $user = $parts[0]
            $domain = $parts[1]
            $maskedUser = if ($user.Length -le 2) { $user[0] + '***' } else { $user.Substring(0, 2) + '***' }
            return "$maskedUser@$domain"
        })
    }

    return $InputString
}
