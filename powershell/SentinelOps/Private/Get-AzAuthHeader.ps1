function Convert-SecureStringToPlainText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        $TokenInput
    )

    if ($null -eq $TokenInput) {
        return $null
    }

    # Handle SecureString (standard in modern Az.Accounts 2.12+)
    if ($TokenInput -is [System.Security.SecureString]) {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($TokenInput)
        try {
            return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        }
        finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }

    if ($TokenInput -is [string]) {
        return $TokenInput
    }

    return [string]$TokenInput
}

function Get-AzAuthHeader {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        $BearerToken,

        [Parameter(Mandatory = $false)]
        [string]$ResourceUrl = 'https://management.azure.com/'
    )

    # 0. User provided BearerToken directly
    if ($BearerToken) {
        $plainToken = Convert-SecureStringToPlainText -TokenInput $BearerToken
        return @{
            'Authorization' = "Bearer $plainToken"
            'Content-Type'  = 'application/json'
        }
    }

    # 1. Try Az module Get-AzAccessToken
    if (Get-Command -Name 'Get-AzAccessToken' -ErrorAction SilentlyContinue) {
        $tokenObj = $null
        if ($ResourceUrl -like '*loganalytics*') {
            # Try specific Log Analytics data-plane resource targets in priority order
            $dataTargets = @(
                'https://api.loganalytics.io',
                'https://api.loganalytics.azure.com',
                'ca7f329b-70ff-49c8-bc81-1fedf3708442'
            )

            $tenantId = $null
            if (Get-Command -Name 'Get-AzContext' -ErrorAction SilentlyContinue) {
                try {
                    $tenantId = (Get-AzContext).Tenant.Id
                }
                catch {}
            }

            foreach ($target in $dataTargets) {
                try {
                    if ($tenantId) {
                        $tokenObj = Get-AzAccessToken -ResourceUrl $target -TenantId $tenantId -ErrorAction Stop
                    }
                    else {
                        $tokenObj = Get-AzAccessToken -ResourceUrl $target -ErrorAction Stop
                    }
                    if ($tokenObj) { break }
                }
                catch {
                    Write-Verbose "Get-AzAccessToken failed for $target - $_"
                }
            }

            if (-not $tokenObj) {
                Write-Verbose "Could not acquire a dedicated Log Analytics data-plane token via Az module."
            }
        }
        else {
            try {
                $tokenObj = Get-AzAccessToken -ResourceUrl $ResourceUrl -ErrorAction Stop
            }
            catch {
                Write-Verbose "Get-AzAccessToken failed for ${ResourceUrl} - $_"
            }
        }

        if ($tokenObj) {
            # Extract token and convert from SecureString to plain text string if needed
            $raw = if ($tokenObj.Token) { $tokenObj.Token } else { $tokenObj }
            $tokenStr = Convert-SecureStringToPlainText -TokenInput $raw
            if ($tokenStr) {
                return @{
                    'Authorization' = "Bearer $tokenStr"
                    'Content-Type'  = 'application/json'
                }
            }
        }
    }

    # 2. Try Azure CLI (az account get-access-token)
    if (Get-Command -Name 'az' -ErrorAction SilentlyContinue) {
        try {
            $cliResource = if ($ResourceUrl -like '*loganalytics*') { 'https://api.loganalytics.io' } else { 'https://management.azure.com' }
            $tokenJson = az account get-access-token --resource $cliResource --output json 2>$null
            if ($tokenJson) {
                $parsed = $tokenJson | ConvertFrom-Json
                if ($parsed.accessToken) {
                    return @{
                        'Authorization' = "Bearer $($parsed.accessToken)"
                        'Content-Type'  = 'application/json'
                    }
                }
            }
        }
        catch {
            Write-Verbose "Azure CLI token acquisition failed: $_"
        }
    }

    # 3. Try Service Principal Environment Variables
    $clientId = $env:AZURE_CLIENT_ID
    $clientSecret = $env:AZURE_CLIENT_SECRET
    $tenantId = $env:AZURE_TENANT_ID

    if ($clientId -and $clientSecret -and $tenantId) {
        try {
            $scope = if ($ResourceUrl -like '*loganalytics*') { 'https://api.loganalytics.io/.default' } else { 'https://management.azure.com/.default' }
            $tokenUrl = "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token"
            $body = @{
                client_id     = $clientId
                client_secret = $clientSecret
                scope         = $scope
                grant_type    = 'client_credentials'
            }
            $response = Invoke-RestMethod -Uri $tokenUrl -Method Post -Body $body -ErrorAction Stop
            if ($response -and $response.access_token) {
                return @{
                    'Authorization' = "Bearer $($response.access_token)"
                    'Content-Type'  = 'application/json'
                }
            }
        }
        catch {
            Write-Verbose "Service principal token acquisition failed: $_"
        }
    }

    throw "No Azure authentication available for '$ResourceUrl'. Please run 'Connect-AzAccount' or route query through ARM."
}
