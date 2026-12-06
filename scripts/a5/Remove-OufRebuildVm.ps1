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
foreach ($other in $vms | Where-Object { $_.Id.ToString() -ne $state.VmId }) {
    $paths = @($other.Path, $other.ConfigurationLocation, $other.CheckpointFileLocation) +
        @(Get-VMHardDiskDrive -VM $other | Select-Object -ExpandProperty Path) +
        @(Get-VMDvdDrive -VM $other | Select-Object -ExpandProperty Path)
    foreach ($path in $paths) {
        if ($path -and ($path -eq $run -or $path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase))) {
            throw 'Another VM uses the deletion target.'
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
