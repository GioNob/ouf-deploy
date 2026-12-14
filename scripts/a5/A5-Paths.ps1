function Get-A5RunPath {
    param([string]$Root, [string]$Name)

    if ($Name -cnotmatch '^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$') {
        throw 'Invalid VM workspace name.'
    }
    $directory = Get-Item -LiteralPath $Root -ErrorAction Stop
    if ($directory -isnot [IO.DirectoryInfo] -or $directory.FullName.StartsWith('\\')) {
        throw 'Use an existing local directory for the VM workspace.'
    }
    for ($parent = $directory; $null -ne $parent; $parent = $parent.Parent) {
        if (($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (Test-Path -LiteralPath (Join-Path $parent.FullName '.git'))) {
            throw 'The VM workspace must be outside Git worktrees and cannot traverse reparse points.'
        }
    }
    Join-Path $directory.FullName $Name
}

function Get-A5SeedProjection {
    param([string]$Python, [string]$Context, [string]$Digest, [string]$HostId)

    $compiler = Join-Path $PSScriptRoot 'installer-seed.py'
    $exe = (Get-Command -Name $Python -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $json = & {
        # Windows PowerShell 5.1 can turn redirected native stderr into a
        # terminating error under Stop, before we can check the exit code.
        $ErrorActionPreference = 'Continue'
        & $exe -I -B $compiler $Context $Digest $HostId 2>$null
        if ($LASTEXITCODE -ne 0) { throw 'Seed input rejected.' }
    }
    if ($json -isnot [string] -or [string]::IsNullOrWhiteSpace($json)) { throw 'Seed input rejected.' }
    try { ConvertFrom-Json -InputObject $json -ErrorAction Stop }
    catch { throw 'Seed input rejected.' }
}

function Write-A5Text {
    param([string]$Path, [string]$Content)

    [IO.File]::WriteAllText($Path, $Content.Replace([string][char]13, ''), [Text.UTF8Encoding]::new($false))
}
