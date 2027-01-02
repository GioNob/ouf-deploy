#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$SeedContext,
    [string]$SeedSha256,
    [string]$HostId,
    [string]$Python,
    [switch]$SeedOnly,
    [ValidatePattern('^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')][string]$VmName,
    [string]$RunRoot,
    [string]$SwitchName,
    # Disposable D-238 lab only. Leave Docker provisioning to the offline installer.
    [ValidatePattern('^[a-z0-9][a-z0-9.-]{0,62}[a-z0-9]$')][string]$LabDnsName,
    [string]$ImagePath,
    [ValidatePattern('^[0-9a-fA-F]{128}$')][string]$ExpectedSha512,
    [string]$QemuImg,
    [string]$Oscdimg,
    [ValidatePattern('^[a-z_][a-z0-9_-]{0,30}$')][string]$GuestUser = 'ouf-lab',
    [ValidateRange(1, 64)][int]$CpuCount = 8,
    [ValidateRange(2, 256)][int]$MemoryGiB = 16,
    [ValidateRange(16, 16384)][int]$DiskGiB = 200,
    [ValidateRange(30, 7200)][int]$SshTimeoutSeconds = 1800,
    [ipaddress]$GuestIpAddress,
    [string]$Ssh = (Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'),
    [string]$SshKeygen = (Join-Path $env:SystemRoot 'System32\OpenSSH\ssh-keygen.exe')
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\A5-Paths.ps1"

function Invoke-A5Native {
    param([string]$Tool, [string[]]$ToolArgs)
    & $Tool @ToolArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Tool failed: $(Split-Path -Leaf $Tool) ($LASTEXITCODE)." }
}

function Test-A5Ssh {
    param([string]$Address, [string]$Config, [string]$Alias)
    $ErrorActionPreference = 'Continue'
    $check = 'test -f /var/lib/cloud/instance/boot-finished || exit 43; sudo -n cloud-init status >/dev/null 2>&1 && test -f /run/a5-docker-ready || exit 42'
    if ($LabDnsName) {
        $check = 'test -f /var/lib/cloud/instance/boot-finished || exit 43; sudo -n cloud-init status >/dev/null 2>&1 || exit 42'
    }
    & $Ssh -F $Config -o "HostName=$Address" $Alias $check 2>$null | Out-Null
    $LASTEXITCODE
}

$projection = $null
$seedKeys = @('SeedContext', 'SeedSha256', 'HostId', 'Python', 'SeedOnly')
if ($PSBoundParameters.Keys | Where-Object { $_ -in $seedKeys }) {
    if (-not $SeedContext -or -not $SeedSha256 -or -not $HostId -or -not $Python -or
        ($PSBoundParameters.Keys | Where-Object { $_ -notin ($seedKeys + @('QemuImg', 'Oscdimg')) })) {
        throw 'Use SeedContext, SeedSha256, HostId and Python without VM overrides.'
    }
    $projection = Get-A5SeedProjection $Python $SeedContext $SeedSha256 $HostId
    $VmName = $projection.vmName
    $RunRoot = $projection.runRoot
    $SwitchName = $projection.switchName
    $ImagePath = $projection.imagePath
    $ExpectedSha512 = $projection.imageSha512
    $CpuCount = $projection.cpuCount
    $MemoryGiB = $projection.memoryGiB
    $DiskGiB = $projection.diskGiB
}
if (-not $VmName -or -not $RunRoot -or -not $SwitchName -or -not $ImagePath -or
    -not $ExpectedSha512 -or (-not $SeedOnly -and (-not $QemuImg -or -not $Oscdimg))) {
    throw 'Supply VmName, RunRoot, SwitchName, ImagePath, ExpectedSha512, QemuImg and Oscdimg.'
}
if ($GuestUser -in @('root', 'nobody')) { throw 'Choose a dedicated unprivileged login name.' }
if ($GuestIpAddress -and $GuestIpAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
    throw 'The optional explicit guest address must be IPv4.'
}
$run = Get-A5RunPath -Root $RunRoot -Name $VmName
if (Test-Path -LiteralPath $run) { throw 'A VM workspace already exists for this name.' }
# Windows PowerShell 5.1 can expose the Utility cmdlets without the Get-FileHash function.
$sha512 = [Security.Cryptography.SHA512]::Create()
$imageStream = $null
try {
    $image = (Get-Item -LiteralPath $ImagePath).FullName
    $imageStream = [IO.File]::OpenRead($image)
    $actualSha512 = [BitConverter]::ToString($sha512.ComputeHash($imageStream)).Replace('-', '')
} catch {
    throw 'Cannot read the qcow2 image for verification.'
} finally {
    if ($null -ne $imageStream) { $imageStream.Dispose() }
    $sha512.Dispose()
}
if ($actualSha512 -ne $ExpectedSha512) {
    throw 'The qcow2 SHA-512 does not match the independently supplied digest.'
}
$id = [guid]::NewGuid().ToString('N')
$hostname = $VmName.ToLowerInvariant()
$metadata = "instance-id: $id$([char]10)local-hostname: $hostname$([char]10)"
if ($SeedOnly) {
    return [pscustomobject]@{ Status = 'OFFLINE'; InstanceId = $id; UserDataSha256 = $projection.userDataSha256
        CpuCount = $CpuCount; MemoryGiB = $MemoryGiB; DiskGiB = $DiskGiB }
}
$QemuImg = (Get-Command -Name $QemuImg -CommandType Application).Source
$Oscdimg = (Get-Command -Name $Oscdimg -CommandType Application).Source
if (-not $projection) {
    $Ssh = (Get-Command -Name $Ssh -CommandType Application | Select-Object -First 1).Source
    $SshKeygen = (Get-Command -Name $SshKeygen -CommandType Application | Select-Object -First 1).Source
}
Import-Module Hyper-V
$switches = @(Get-VMSwitch -Name $SwitchName)
if ($switches.Count -ne 1 -or $switches[0].Name -cne $SwitchName) { throw 'Switch mismatch.' }
if ($LabDnsName -and $switches[0].SwitchType -ne 'Internal') { throw 'Use an internal lab switch.' }
if (Get-VM | Where-Object Name -eq $VmName) { throw 'Hyper-V already has a VM with this name.' }

$security = [Security.AccessControl.DirectorySecurity]::new()
$security.SetAccessRuleProtection($true, $false)
$identities = @([Security.Principal.WindowsIdentity]::GetCurrent().User,
    [Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
    [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
foreach ($sid in $identities) {
    $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
}
$workspace = [IO.Directory]::CreateDirectory($run, $security)
if ($workspace.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'The VM workspace is a reparse point.'
}
$alias = "a5-$id"
$marker = Join-Path $run 'a5-vm.json'
$state = [ordered]@{ RunId = $id; VmName = $VmName; VmId = $null; GuestAddress = $null }
$reservation = [IO.StreamWriter]::new([IO.File]::Open($marker, [IO.FileMode]::CreateNew))
try {
    $reservation.WriteLine(($state | ConvertTo-Json))
} finally {
    $reservation.Dispose()
}

$disk = Join-Path $run 'guest.vhdx'
$seed = Join-Path $run 'cidata.iso'
$seedDirectory = Join-Path $run 'seed'
$clientKey = Join-Path $run 'client_ed25519'
$hostKey = Join-Path $run 'host_ed25519'
$knownHosts = Join-Path $run 'known_hosts'
$sshConfig = Join-Path $run 'ssh_config'
$null = New-Item -ItemType Directory -Path $seedDirectory

try {
    Write-A5Text (Join-Path $seedDirectory 'meta-data') $metadata
    if ($projection) {
        [IO.File]::WriteAllBytes((Join-Path $seedDirectory 'user-data'),
            [Convert]::FromBase64String($projection.userData))
    } else {
        Invoke-A5Native $SshKeygen @('-q', '-t', 'ed25519', '-N', '""', '-f', $clientKey)
        Invoke-A5Native $SshKeygen @('-q', '-t', 'ed25519', '-N', '""', '-f', $hostKey)
        $clientPublic = (Get-Content -LiteralPath "$clientKey.pub" -Raw).Trim()
        $hostPublic = ((Get-Content -LiteralPath "$hostKey.pub" -Raw).Trim() -split '\s+')[0..1] -join ' '
        $hostPrivate = ((Get-Content -LiteralPath $hostKey | ForEach-Object { "    $_" }) -join [char]10)
        $userData = @"
#cloud-config
users:
  - name: "$GuestUser"
    shell: /bin/bash
    lock_passwd: true
    sudo: 'ALL=(ALL) NOPASSWD:ALL'
    ssh_authorized_keys:
      - $clientPublic
disable_root: true
ssh_pwauth: false
ssh_deletekeys: true
ssh_keys:
  ed25519_public: $hostPublic
  ed25519_private: |
$hostPrivate
"@
        if ($LabDnsName) {
            $userData += "`nfqdn: $LabDnsName`nprefer_fqdn_over_hostname: true`nmanage_etc_hosts: true`n"
        } else {
            $installer = ((Get-Content -LiteralPath "$PSScriptRoot\install-docker.sh" | ForEach-Object { "      $_" }) -join [char]10)
            $userData += @"

write_files:
  - path: /usr/local/sbin/a5-install-docker
    permissions: '0700'
    content: |
$installer
runcmd:
  - [/usr/local/sbin/a5-install-docker]
"@
        }
        Write-A5Text (Join-Path $seedDirectory 'user-data') $userData
        Write-A5Text $knownHosts "$alias $hostPublic$([char]10)"
        # Forward slashes preserve Windows paths with spaces in OpenSSH configuration files.
        $config = @"
Host $alias
    User $GuestUser
    IdentityFile "$($clientKey.Replace('\', '/'))"
    UserKnownHostsFile "$($knownHosts.Replace('\', '/'))"
    GlobalKnownHostsFile none
    HostKeyAlias $alias
    HostKeyAlgorithms ssh-ed25519
    StrictHostKeyChecking yes
    UpdateHostKeys no
    BatchMode yes
    IdentitiesOnly yes
    IdentityAgent none
    ForwardAgent no
    ConnectTimeout 3
    ServerAliveInterval 3
    ServerAliveCountMax 1
"@
        Write-A5Text $sshConfig $config
    }
    Invoke-A5Native $Oscdimg @('-j1', '-lCIDATA', $seedDirectory, $seed)
} finally {
    foreach ($path in @($hostKey, "$hostKey.pub", (Join-Path $seedDirectory 'user-data'), (Join-Path $seedDirectory 'meta-data'))) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
    Remove-Item -LiteralPath $seedDirectory
}

Invoke-A5Native $QemuImg @('convert', '-f', 'qcow2', '-O', 'vhdx', '-o', 'subformat=dynamic', $image, $disk)
# qemu-img writes a sparse file; Hyper-V refuses to resize sparse VHDX (0xC03A001A).
Invoke-A5Native (Join-Path $env:SystemRoot 'System32\fsutil.exe') @('sparse', 'setflag', $disk, '0')
$size = $DiskGiB * 1GB
$minimum = (Get-VHD -Path $disk).Size
if ($size -lt $minimum) { throw 'Requested capacity is smaller than the cloud image virtual disk.' }
if ($size -gt $minimum) { Resize-VHD -Path $disk -SizeBytes $size }
$vm = New-VM -Name $VmName -Generation 2 -MemoryStartupBytes ($MemoryGiB * 1GB) -VHDPath $disk -Path $run -SwitchName $SwitchName
try {
    Set-VM -VM $vm -Notes "OUF A5 $id" -AutomaticStartAction Nothing -AutomaticStopAction ShutDown -CheckpointType Disabled
    $state.VmId = $vm.Id.ToString()
    Write-A5Text $marker ($state | ConvertTo-Json)
} catch {
    Remove-VM -VM $vm -Force -Confirm:$false
    throw
}
Set-VMMemory -VM $vm -DynamicMemoryEnabled $false
Set-VMProcessor -VM $vm -Count $CpuCount
$dvd = Add-VMDvdDrive -VM $vm -Path $seed -PassThru
Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority -FirstBootDevice (Get-VMHardDiskDrive -VM $vm)
Start-VM -VM $vm
if ($projection) {
    # Guest-generated SSH host keys are authenticated separately by the custodian.
    return [pscustomobject]@{ Status = 'BOOT_PENDING'; VmId = $state.VmId; InstanceId = $id
        UserDataSha256 = $projection.userDataSha256 }
}

$deadline = [Diagnostics.Stopwatch]::StartNew()
while ($deadline.Elapsed.TotalSeconds -lt $SshTimeoutSeconds) {
    if ($GuestIpAddress) {
        $addresses = @($GuestIpAddress.IPAddressToString)
    } else {
        $addresses = (Get-VMNetworkAdapter -VM $vm).IPAddresses | Where-Object {
            $parsed = $null
            [ipaddress]::TryParse($_, [ref]$parsed) -and
                $parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and $_ -notlike '169.254.*'
        }
    }
    foreach ($address in $addresses) {
        $status = Test-A5Ssh $address $sshConfig $alias
        if ($status -eq 42) { throw 'The VM booted, but cloud-init or Docker provisioning failed.' }
        if ($status -eq 0) {
            Remove-VMDvdDrive -VMDvdDrive $dvd
            Remove-Item -LiteralPath $seed -Force
            Write-A5Text $sshConfig ($config + "$([char]10)    HostName $address$([char]10)")
            $state.GuestAddress = $address
            Write-A5Text $marker ($state | ConvertTo-Json)
            return [pscustomobject]@{ VmName = $VmName; VmId = $state.VmId; GuestAddress = $address; SshConfig = $sshConfig; SshHost = $alias }
        }
    }
    Start-Sleep -Seconds 3
}
throw 'Timed out waiting for pinned SSH and successful cloud-init. Inspect the VM before teardown.'
