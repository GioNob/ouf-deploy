"""Offline regression tests for the Windows A5 VM scripts."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts" / "a5"
POWERSHELL = shutil.which("powershell.exe")


@unittest.skipUnless(os.name == "nt" and POWERSHELL, "Requires Windows PowerShell")
class A5HyperVTests(unittest.TestCase):
    def test_seed_projection_separates_native_stderr_from_result_and_rejection(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        paths = root / "A5-Paths.ps1"
        shutil.copyfile(SCRIPTS / paths.name, paths)
        (root / "installer-seed.py").write_text(
            'import sys\n'
            'print("SYNTHETIC_DIAGNOSTIC", file=sys.stderr)\n'
            'mode = sys.argv[1]\n'
            'if mode != "empty":\n'
            '    print("invalid" if mode == "invalid" else \'{"result":"synthetic"}\')\n'
            'sys.exit(1 if mode == "failure" else 0)\n', encoding="utf-8")
        command = r"""
            $ErrorActionPreference = 'Stop'
            . $env:OUF_TEST_A5_SCRIPT
            try {
                (Get-A5SeedProjection $env:A5_PYTHON $env:A5_MODE digest core).result
            } catch { $_.Exception.Message }
            if ($ErrorActionPreference -ne 'Stop') { throw 'Error preference changed.' }
        """
        for mode in ("success", "failure", "empty", "invalid"):
            with self.subTest(mode=mode):
                result = self.run_powershell(paths, command, A5_PYTHON=sys.executable, A5_MODE=mode)
                self.assertEqual(result, "synthetic" if mode == "success" else "Seed input rejected.")

    def test_static_mac_only_for_seed_before_start(self):
        source = (SCRIPTS / "New-OufRebuildVm.ps1").read_text(encoding="utf-8")
        setup = source[source.index("$vm = New-VM"):source.index("Start-VM -VM")]
        self.assertRegex(setup, r"if \(\$projection\) \{\s+Set-VMNetworkAdapter -VM \$vm -StaticMacAddress ")
        self.assertIn("$projection.macAddress.Replace(':', '')", setup)

    def test_seed_only_checks_image_and_rotates_instance_before_hyperv(self):
        from test_installer_seed import compile_one, fixture, sha, snapshot

        # Keep the compiler at the same depth in this checkout, with the approved blobs.
        scripts = snapshot(Path(self.enterContext(tempfile.TemporaryDirectory(dir=SCRIPTS.parent))))
        for name in ("New-OufRebuildVm.ps1", "A5-Paths.ps1", "installer-seed.py"):
            shutil.copyfile(SCRIPTS / name, scripts / name)

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            ctx = fixture(root)
            # Check the same input and pinned payloads independently of PowerShell.
            projection = compile_one(root, ctx, scripts=scripts)
            image = Path(projection["imagePath"])
            self.assertEqual(image, Path(ctx["binding"]["imagePath"]))
            self.assertEqual(hashlib.sha512(image.read_bytes()).hexdigest(), projection["imageSha512"])
            path = root / "context"
            command = r"""
                $ErrorActionPreference = 'Stop'
                if ($env:A5_CASE -eq 'cmdlets-only') {
                    # -Cmdlet * still allows qualified calls to functions in the loaded module.
                    # Load only the binary cmdlets, without the 5.1 script function Get-FileHash.
                    Import-Module Microsoft.PowerShell.Management
                    $utility = (Get-Command ConvertFrom-Json -CommandType Cmdlet).ImplementingType.Assembly
                    Get-Module Microsoft.PowerShell.Utility | Remove-Module
                    Import-Module -Assembly $utility
                    $PSModuleAutoLoadingPreference = 'None'
                    if (Get-Command Get-FileHash, Microsoft.PowerShell.Utility\Get-FileHash -ErrorAction SilentlyContinue) {
                        throw 'Expected a session without Get-FileHash.'
                    }
                }
                function Import-Module { throw 'Unexpected Hyper-V access.' }
                $params = @{ SeedContext=$env:A5_CONTEXT; SeedSha256=$env:A5_DIGEST;
                    HostId='core'; Python=$env:A5_PYTHON; SeedOnly=$true }
                if ($env:A5_CASE -eq 'override') { $params.CpuCount = 1 }
                try {
                    $result = & $env:OUF_TEST_A5_SCRIPT @params
                } catch {
                    if ($env:A5_EXPECT_ERROR -and $_.Exception.Message.Contains($env:A5_EXPECT_ERROR)) {
                        'REJECTED'
                        return
                    }
                    $source = [IO.Path]::GetFileName($_.InvocationInfo.ScriptName)
                    $line = $_.InvocationInfo.ScriptLineNumber
                    $category = $_.CategoryInfo.Category
                    if ($_.Exception -is [Management.Automation.CommandNotFoundException] -and
                        $_.Exception.CommandName -in @('Get-FileHash', 'Microsoft.PowerShell.Utility\Get-FileHash',
                            'Get-A5RunPath', 'Get-A5SeedProjection', 'Get-Item', 'Test-Path', 'Join-Path', 'Select-Object')) {
                        $source = $_.Exception.CommandName
                    }
                    throw "Unexpected seed failure ($category, $source line $line)."
                }
                $result | ConvertTo-Json -Compress
            """
            def invoke(case="valid", digest=sha(ctx), expected=""):
                return self.run_powershell(scripts / "New-OufRebuildVm.ps1", command,
                                           A5_CONTEXT=str(path), A5_DIGEST=digest, A5_PYTHON=sys.executable,
                                           A5_CASE=case, A5_EXPECT_ERROR=expected)

            self.assertEqual(invoke(digest="0" * 64, expected="Seed input rejected."), "REJECTED")
            bad = dict(ctx, binding=dict(ctx["binding"], address="SYNTHETIC_PRIVATE_INPUT"))
            path.write_bytes(json.dumps(bad, sort_keys=True, separators=(",", ":")).encode())
            self.assertEqual(invoke(digest=sha(bad), expected="SEED_BINDING $.binding.address"), "REJECTED")
            compile_one(root, ctx, scripts=scripts)
            first, second = json.loads(invoke()), json.loads(invoke())
            self.assertNotEqual(first.pop("InstanceId"), second.pop("InstanceId"))
            self.assertEqual(first, second)
            self.assertEqual(first["Status"], "OFFLINE")
            self.assertEqual(first["UserDataSha256"], projection["userDataSha256"])
            self.assertEqual(first["CpuCount"], 8)
            limited = json.loads(invoke("cmdlets-only"))
            self.assertTrue(limited.pop("InstanceId"))
            self.assertEqual(limited, first)
            self.assertFalse((root / "core").exists())
            self.assertEqual(invoke("override", expected="without VM overrides"), "REJECTED")
            image.write_bytes(b"tampered")
            mismatch = "The qcow2 SHA-512 does not match the independently supplied digest."
            self.assertEqual(invoke(expected=mismatch), "REJECTED")
            self.assertEqual(invoke("cmdlets-only", expected=mismatch), "REJECTED")
            image.unlink()
            self.assertEqual(invoke(expected="Cannot read the qcow2 image for verification."), "REJECTED")
            self.assertFalse((root / "core").exists())

    def run_powershell(self, script, command, **settings):
        result = subprocess.run(
            [
                POWERSHELL, "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "RemoteSigned", "-Command", command,
            ],
            env={**os.environ, "OUF_TEST_A5_SCRIPT": str(SCRIPTS / script), **settings},
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_teardown_checks_the_entire_disk_chain(self):
        command = r"""
            $root = $env:OUF_TEST_A5_ROOT
            $diskRoot = [IO.Path]::GetFullPath($root)
            $child = Join-Path $diskRoot 'child.vhdx'
            $parent = Join-Path $diskRoot 'parent.vhdx'
            $base = Join-Path $diskRoot $env:OUF_TEST_A5_BASE
            $externalBase = Join-Path $diskRoot 'base.vhdx'
            $missingBase = Join-Path $diskRoot 'missing.vhdx'
            function Import-Module {}
            function Get-VM { [pscustomobject]@{ Id = [guid]::NewGuid(); State = 'Off' } }
            function Get-VMDvdDrive {}
            function Get-VMHardDiskDrive { [pscustomobject]@{ Path = $child } }
            function Get-VHD {
                [CmdletBinding()] param([string]$Path)
                switch ($Path) {
                    $child {
                        [pscustomobject]@{ VhdType = 'Differencing'; ParentPath = $parent }
                    }
                    $parent { [pscustomobject]@{ VhdType = 'Differencing'; ParentPath = $base } }
                    $externalBase { [pscustomobject]@{ VhdType = 'Dynamic' } }
                    $missingBase { throw 'Fixture VHD could not be read.' }
                    default { throw 'Unexpected VHD path in fixture.' }
                }
            }
            function Remove-Item {
                param([string]$LiteralPath, [switch]$Recurse, [switch]$Force, [switch]$Confirm)
                'Workspace removal requested.'
            }
            try {
                & $env:OUF_TEST_A5_SCRIPT -VmName a5-fixture -RunRoot $root -Destroy -Confirm:$false
            } catch {
                $_.Exception.Message
            }
        """
        cases = (
            (r"a5-fixture\guest.vhdx", "Another VM uses the deletion target."),
            ("missing.vhdx", "Fixture VHD could not be read."),
            ("base.vhdx", "Workspace removal requested."),
        )
        with tempfile.TemporaryDirectory() as root:
            workspace = Path(root) / "a5-fixture"
            workspace.mkdir()
            (workspace / "a5-vm.json").write_text(
                json.dumps({"VmName": "a5-fixture", "RunId": "0" * 32, "VmId": None}),
                encoding="utf-8",
            )
            for base, expected in cases:
                with self.subTest(base=base):
                    result = self.run_powershell(
                        "Remove-OufRebuildVm.ps1",
                        command,
                        # Exercise normalization even when the runner lacks 8.3 names.
                        OUF_TEST_A5_ROOT=root + r"\.",
                        OUF_TEST_A5_BASE=base,
                    )
                    self.assertEqual(result, expected)

    def test_cloud_init_seed_quotes_a_boolean_like_guest_user(self):
        seed = self.run_powershell(
            "New-OufRebuildVm.ps1",
            r"""
            $ErrorActionPreference = 'Stop'
            $ast = [Management.Automation.Language.Parser]::ParseFile(
                $env:OUF_TEST_A5_SCRIPT, [ref]$null, [ref]$null)
            $template = $ast.Find({
                param($node)
                $node -is [Management.Automation.Language.AssignmentStatementAst] -and
                    $node.Left.Extent.Text -eq '$userData'
            }, $false)
            $GuestUser = 'on'
            . ([scriptblock]::Create($template.Extent.Text))
            $userData
            """,
        )
        names = re.findall(r"^  - name: (.+)$", seed, re.MULTILINE)
        self.assertEqual(names, [json.dumps("on")])
