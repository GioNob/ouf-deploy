#requires -Version 5.1
[CmdletBinding()]
param(
    [uri]$ImageUri,
    [ValidatePattern('^[0-9a-fA-F]{128}$')][string]$ExpectedSha512,
    [string]$Destination
)

$ErrorActionPreference = 'Stop'
if (-not $ExpectedSha512 -or -not $Destination -or -not $ImageUri) {
    throw 'Supply ImageUri, ExpectedSha512 and Destination.'
}
if (-not $ImageUri.IsAbsoluteUri -or $ImageUri.Scheme -ne 'https' -or
    $ImageUri.Host -ne 'cloud.debian.org' -or -not $ImageUri.IsDefaultPort -or
    $ImageUri.UserInfo -or $ImageUri.Query -or $ImageUri.Fragment -or
    $ImageUri.AbsolutePath -cnotmatch '^/images/cloud/trixie/(?<build>[0-9]+-[0-9]+)/debian-13-generic-amd64-\k<build>\.qcow2$') {
    throw 'Supply the HTTPS URL of a versioned Debian 13 generic amd64 qcow2 from cloud.debian.org.'
}

$destinationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
$directory = Split-Path -Parent $destinationPath
if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
    throw 'Create the image cache directory before downloading.'
}
if (Test-Path -LiteralPath $destinationPath) {
    if ((Get-FileHash -LiteralPath $destinationPath -Algorithm SHA512).Hash -ne $ExpectedSha512) {
        throw 'Cached image SHA-512 does not match the independently supplied digest.'
    }
    return Get-Item -LiteralPath $destinationPath
}

$temporary = Join-Path $directory ('.a5-image-' + [guid]::NewGuid().ToString('N') + '.partial')
Add-Type -AssemblyName System.Net.Http
$previousTls = [Net.ServicePointManager]::SecurityProtocol
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $client = New-Object System.Net.Http.HttpClient -ArgumentList $handler
    try {
        $uri = $ImageUri
        for ($redirects = 0; ; $redirects++) {
            $response = $client.GetAsync($uri, [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            try {
                if ([int]$response.StatusCode -in 301, 302, 303, 307, 308) {
                    if ($redirects -ge 5) { throw 'Debian image download exceeded five redirects.' }
                    $location = $response.Headers.Location
                    if ($null -eq $location) { throw 'Debian image redirect lacks a Location header.' }
                    $uri = [uri]::new($uri, $location.OriginalString)
                    if ($uri.Scheme -ne 'https') { throw 'Debian image redirects must use HTTPS.' }
                    continue
                }
                $null = $response.EnsureSuccessStatusCode()
                $output = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew)
                try {
                    $null = $response.Content.CopyToAsync($output).GetAwaiter().GetResult()
                } finally {
                    $output.Dispose()
                }
                break
            } finally {
                $response.Dispose()
            }
        }
    } finally {
        $client.Dispose()
    }
    if ((Get-FileHash -LiteralPath $temporary -Algorithm SHA512).Hash -ne $ExpectedSha512) {
        throw 'Downloaded image SHA-512 does not match the independently supplied digest.'
    }
    [IO.File]::Move($temporary, $destinationPath)
} finally {
    [Net.ServicePointManager]::SecurityProtocol = $previousTls
    if (Test-Path -LiteralPath $temporary) {
        Remove-Item -LiteralPath $temporary -Force
    }
}
Get-Item -LiteralPath $destinationPath
