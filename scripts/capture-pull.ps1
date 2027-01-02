#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ProfilePath,
    [ValidateSet('plan','apply','fetch','verify')][string]$Action = 'fetch',
    [ValidatePattern('^[0-9a-f]{64}$')][string]$PlanSha256
)
$ErrorActionPreference = 'Stop'
$file = (Resolve-Path -LiteralPath $ProfilePath).ProviderPath
$config = Get-Content -LiteralPath $file -Encoding UTF8 -Raw | ConvertFrom-Json
$dest = $config.survey.destination
if ($dest.mode -ne 'pull') { throw 'Profilo pull richiesto' }
$arguments = @('-I','-B', (Join-Path $PSScriptRoot 'capture.py'), 'pull', $file, $Action)
if ($Action -eq 'apply') {
    if (!$PlanSha256) { throw 'Manca la SHA256 del piano' }
    $arguments += @('--plan-sha256', $PlanSha256)
}
$previous = $env:Path
try {
    $env:Path = (Join-Path $env:SystemRoot 'System32\OpenSSH') + ';' + $previous
    if ($Action -ne 'verify') {
        foreach ($tool in 'scp','ssh') {
            $null = Get-Command "$tool.exe" -CommandType Application
        }
    }
    & $dest.localPython @arguments
    if ($LASTEXITCODE -ne 0) { throw 'Cattura non completata' }
} finally {
    $env:Path = $previous
}
