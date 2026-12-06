#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low')]
param(
    [ValidatePattern('^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')][string]$VmName,
    [string]$RunRoot,
    [switch]$Destroy
)

$ErrorActionPreference = 'Stop'
if (-not $VmName -or -not $RunRoot -or -not $Destroy) {
    throw 'Supply VmName, RunRoot and -Destroy to remove this disposable VM.'
}
. "$PSScriptRoot\A5-Paths.ps1"
$run = Get-A5RunPath -Root $RunRoot -Name $VmName
$directory = Get-Item -LiteralPath $run
if ($directory -isnot [IO.DirectoryInfo] -or $directory.FullName -ne $run) {
    throw 'The deletion target is not the expected VM workspace.'
}

$directories = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
$directories.Push($directory)
while ($directories.Count) {
    $current = $directories.Pop()
    if ($current.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'A reparse point exists in the VM workspace.'
    }
    foreach ($item in Get-ChildItem -LiteralPath $current.FullName -Force) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'A reparse point exists in the VM workspace.'
        }
        if ($item.PSIsContainer) { $directories.Push($item) }
    }
}

$state = Get-Content -LiteralPath (Join-Path $run 'a5-vm.json') -Raw | ConvertFrom-Json
if ($state.VmName -ne $VmName -or $state.RunId -notmatch '^[0-9a-f]{32}$') {
    throw 'The VM workspace marker does not match the requested VM.'
}

Import-Module Hyper-V
$vms = @(Get-VM)
$vm = $vms | Where-Object { $_.Id.ToString() -eq $state.VmId }
if ($vm -and ($vm.Name -ne $VmName -or $vm.Notes -ne "OUF A5 $($state.RunId)")) {
    throw 'The installed VM does not match the recorded run and VM ID.'
}
$prefix = $run + [IO.Path]::DirectorySeparatorChar
function Assert-A5PathOutsideWorkspace {
    param([string]$Path)

    if ($Path -and ($Path -eq $run -or
        $Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase))) {
        throw 'Another VM uses the deletion target.'
    }
}

foreach ($other in $vms | Where-Object { $_.Id.ToString() -ne $state.VmId }) {
    $paths = @($other.Path, $other.ConfigurationLocation, $other.CheckpointFileLocation) +
        @(Get-VMDvdDrive -VM $other | Select-Object -ExpandProperty Path)
    foreach ($path in $paths) {
        Assert-A5PathOutsideWorkspace $path
    }
    foreach ($drive in Get-VMHardDiskDrive -VM $other) {
        $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $path = $drive.Path
        while ($path) {
            $path = [IO.Path]::GetFullPath($path)
            Assert-A5PathOutsideWorkspace $path
            if (-not $visited.Add($path)) { throw 'Another VM has a cyclic VHD chain.' }
            $vhd = Get-VHD -Path $path -ErrorAction Stop
            if (-not $vhd -or ($vhd.VhdType -eq 'Differencing' -and -not $vhd.ParentPath)) {
                throw 'The VHD chain of another VM could not be verified.'
            }
            $path = $vhd.ParentPath
        }
    }
}

if ($PSCmdlet.ShouldProcess($run, "Destroy disposable VM $VmName and remove its workspace")) {
    if ($vm) {
        if ($vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force -Confirm:$false }
        Remove-VM -VM $vm -Force -Confirm:$false
    }
    Remove-Item -LiteralPath $run -Recurse -Force -Confirm:$false
}
