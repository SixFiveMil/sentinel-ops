function Get-AzAuthHeader {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$BearerToken
    )

    if ($BearerToken) {
        return @{
            'Authorization' = "Bearer $BearerToken"
            'Content-Type'  = 'application/json'
        }
    }

    # 1. Try Az module Get-AzAccessToken if available
    if (Get-Command -Name 'Get-AzAccessToken' -ErrorAction SilentlyContinue) {
        try {
            $tokenObj = Get-AzAccessToken -ResourceUrl 'https://management.azure.com/' -ErrorAction Stop
            if ($tokenObj -and $tokenObj.Token) {
                return @{
                    'Authorization' = "Bearer $($tokenObj.Token)"
                    'Content-Type'  = 'application/json'
                }
            }
        }
        catch {
            Write-Verbose "Get-AzAccessToken failed: $_"
        }
    }

    # 2. Try Service Principal Environment Variables
    $clientId = $env:AZURE_CLIENT_ID
    $clientSecret = $env:AZURE_CLIENT_SECRET
    $tenantId = $env:AZURE_TENANT_ID

    if ($clientId -and $clientSecret -and $tenantId) {
        try {
            $tokenUrl = "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token"
            $body = @{
                client_id     = $clientId
                client_secret = $clientSecret
                scope         = 'https://management.azure.com/.default'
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

    throw "No Azure authentication available. Please run 'Connect-AzAccount' or configure Service Principal environment variables (AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, AZURE_TENANT_ID)."
}
