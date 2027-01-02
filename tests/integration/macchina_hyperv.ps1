#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$Folder,
    [Parameter(Mandatory)][ValidateSet('mount','isolate','cut','start')][string]$Action
)
$ErrorActionPreference = 'Stop'
Import-Module Hyper-V
$marker = Get-Content -LiteralPath (Join-Path $Folder 'a5-vm.json') -Raw | ConvertFrom-Json
$vm = Get-VM -Id ([guid]$marker.VmId)
if ($marker.VmName -cne (Split-Path -Leaf $Folder) -or $vm.Name -cne $marker.VmName -or
    $vm.Notes -cne "OUF A5 $($marker.RunId)" -or
    (Get-VMHardDiskDrive -VM $vm).Path -ne (Join-Path $Folder 'guest.vhdx')) {
    throw 'VM identity mismatch'
}
switch ($Action) {
    mount {
        Add-VMDvdDrive -VM $vm -Path (Join-Path $Folder 'consegna.iso')
    }
    isolate {
        # Switch interno di laboratorio con DHCP. Solo risposte SSH e DHCP.
        $nic = @(Get-VMNetworkAdapter -VM $vm)
        if ($nic.Count -ne 1 -or (Get-VMSwitch -Name $nic[0].SwitchName).SwitchType -ne 'Internal') {
            throw 'Dedicated internal switch required'
        }
        $adapter = $nic[0]
        if (Get-VMNetworkAdapterExtendedAcl -VMNetworkAdapter $adapter) { throw 'Unexpected ACL' }
        foreach ($direction in 'Inbound','Outbound') {
            $scope = @{VMNetworkAdapter=$adapter; Direction=$direction}
            Add-VMNetworkAdapterExtendedAcl @scope -Action Allow -Protocol TCP -LocalPort 22 -Weight 300
            Add-VMNetworkAdapterExtendedAcl @scope -Action Allow -Protocol UDP -LocalPort 68 -RemotePort 67 -Weight 200
            Add-VMNetworkAdapterExtendedAcl @scope -Action Deny -Weight 100
        }
    }
    cut { Stop-VM -VM $vm -TurnOff -Force -Confirm:$false }
    start { Start-VM -VM $vm }
}
