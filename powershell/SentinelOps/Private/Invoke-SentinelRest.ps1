function Invoke-SentinelRest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Uri,

        [Parameter(Mandatory = $false)]
        [string]$Method = 'Get',

        [Parameter(Mandatory = $false)]
        [hashtable]$Headers,

        [Parameter(Mandatory = $false)]
        [string]$Body,

        [Parameter(Mandatory = $false)]
        [int]$MaxRetries = 3,

        [Parameter(Mandatory = $false)]
        [int]$BaseDelaySeconds = 1
    )

    $attempt = 0
    while ($attempt -le $MaxRetries) {
        try {
            $params = @{
                Uri         = $Uri
                Method      = $Method
                Headers     = $Headers
                ErrorAction = 'Stop'
            }
            if ($Body) {
                $params['Body'] = $Body
            }
            $res = Invoke-RestMethod @params
            return $res
        }
        catch {
            $attempt++
            $statusCode = 0
            if ($_.Exception.Response) {
                $statusCode = [int]$_.Exception.Response.StatusCode
            }

            if ($attempt -gt $MaxRetries -or ($statusCode -ne 429 -and $statusCode -lt 500 -and $statusCode -ne 0)) {
                throw $_
            }

            $delay = [math]::Min(20, $BaseDelaySeconds * [math]::Pow(2, $attempt))
            $jitter = (Get-Random -Minimum 100 -Maximum 500) / 1000.0
            $totalDelay = $delay + $jitter
            Write-Verbose "REST request to $Uri encountered error (Status: $statusCode). Retrying in $($totalDelay.ToString('F2')) seconds (Attempt $attempt of $MaxRetries)..."
            Start-Sleep -Seconds $totalDelay
        }
    }
}
