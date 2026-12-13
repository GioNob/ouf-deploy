"""Offline regression tests for the Windows A5 VM scripts."""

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
    def test_seed_only_checks_image_and_rotates_instance_before_hyperv(self):
        from test_installer_seed import fixture, c4_bytes, sha, snapshot

        # Keep the compiler at the same depth in this checkout, with the approved blobs.
        scripts = snapshot(Path(self.enterContext(tempfile.TemporaryDirectory(dir=SCRIPTS.parent))))
        for name in ("New-OufRebuildVm.ps1", "A5-Paths.ps1", "installer-seed.py"):
            shutil.copyfile(SCRIPTS / name, scripts / name)

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            ctx = fixture(root)
            path = root / "context"
            path.write_bytes(c4_bytes(ctx))
            command = r"""
                $ErrorActionPreference = 'Stop'
                function Import-Module { throw 'Unexpected Hyper-V access.' }
                $params = @{ SeedContext=$env:A5_CONTEXT; SeedSha256=$env:A5_DIGEST;
                    HostId='core'; Python=$env:A5_PYTHON; SeedOnly=$true }
                try {
                    & $env:OUF_TEST_A5_SCRIPT @params | ConvertTo-Json -Compress
                } catch { $_.Exception.Message }
            """
            def invoke(code=command):
                return self.run_powershell(scripts / "New-OufRebuildVm.ps1", code, A5_CONTEXT=str(path),
                                           A5_DIGEST=sha(ctx), A5_PYTHON=sys.executable)

            first, second = json.loads(invoke()), json.loads(invoke())
            self.assertNotEqual(first.pop("InstanceId"), second.pop("InstanceId"))
            self.assertEqual(first, second)
            self.assertEqual(first["Status"], "OFFLINE")
            self.assertEqual(first["CpuCount"], 8)
            self.assertFalse((root / "core").exists())
            self.assertIn("without VM overrides", invoke(command.replace("@params |", "@params -CpuCount 1 |")))
            Path(ctx["binding"]["imagePath"]).write_bytes(b"tampered")
            self.assertIn("SHA-512", invoke())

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
