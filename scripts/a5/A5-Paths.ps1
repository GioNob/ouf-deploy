function Get-A5RunPath {
    param([string]$Root, [string]$Name)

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

function Write-A5Text {
    param([string]$Path, [string]$Content)

    [IO.File]::WriteAllText($Path, $Content.Replace([string][char]13, ''), [Text.UTF8Encoding]::new($false))
}
