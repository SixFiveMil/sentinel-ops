function Get-AzAuthHeader {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$BearerToken,

        [Parameter(Mandatory = $false)]
        [string]$ResourceUrl = 'https://management.azure.com/'
    )

    if ($BearerToken) {
        return @{
            'Authorization' = "Bearer $BearerToken"
            'Content-Type'  = 'application/json'
        }
    }

    # 1. Try Az module Get-AzAccessToken
    if (Get-Command -Name 'Get-AzAccessToken' -ErrorAction SilentlyContinue) {
        $tokenObj = $null
        if ($ResourceUrl -like '*loganalytics*') {
            # Try specific Log Analytics resource targets in priority order
            try {
                $tokenObj = Get-AzAccessToken -ResourceUrl 'https://api.loganalytics.io' -ErrorAction Stop
            }
            catch {
                try {
                    $tokenObj = Get-AzAccessToken -ResourceTypeName 'LogAnalytics' -ErrorAction Stop
                }
                catch {
                    try {
                        $tokenObj = Get-AzAccessToken -ResourceTypeName 'OperationalInsights' -ErrorAction Stop
                    }
                    catch {
                        Write-Verbose "Could not get dedicated LogAnalytics data token via Az module: $_"
                    }
                }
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

        if ($tokenObj -and $tokenObj.Token) {
            return @{
                'Authorization' = "Bearer $($tokenObj.Token)"
                'Content-Type'  = 'application/json'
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

    throw "No Azure authentication available. Please run 'Connect-AzAccount' or 'az login'."
}
