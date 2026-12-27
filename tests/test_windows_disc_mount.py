"""Mounting an ISO must wait for the drive letter, which Windows assigns later."""
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from feathered_app.application import media

POWERSHELL = shutil.which('powershell') or shutil.which('pwsh')
# Functions take precedence over the cmdlets of the same name.
STUBS = """
$global:calls = 0
function Mount-DiskImage { param($ImagePath) MOUNT }
function Get-DiskImage { param($ImagePath) if ($ImagePath -ne 'C:\\it''s $(1).iso') { throw 'wrong path' }; $ImagePath }
function Get-Volume { [CmdletBinding()] param([Parameter(ValueFromPipeline = $true)]$Image)
    process { $global:calls++; switch ($global:calls) { ANSWERS } } }
"""


def run_script(answers, mount='', script=media.MOUNT_SCRIPT):
    stubs = STUBS.replace('MOUNT', mount, 1) if mount else STUBS.replace(' MOUNT }', ' }', 1)
    return subprocess.run([POWERSHELL, '-NoProfile', '-NonInteractive', '-Command',
                           stubs.replace('ANSWERS', answers) + script],
                          input="C:\\it's $(1).iso\n", capture_output=True, text=True, timeout=60)


# Only PowerShell can run the script, so these exist only where it does. On Windows
# they always exist and fail, rather than disappear, if it cannot be found.
if os.name == 'nt' or POWERSHELL:
    def test_script_waits_until_windows_has_assigned_the_letter():
        result = run_script("""
            1 { Write-Error 'no volume yet' }
            2 { [pscustomobject]@{ DriveLetter = $null } }
            3 { [pscustomobject]@{ DriveLetter = [char]0 } }
            default { [pscustomobject]@{ DriveLetter = [char]'E' } }""")
        assert (result.returncode, result.stdout.strip()) == (0, 'E'), result.stderr

    def test_script_gives_up_without_a_letter():
        assert 'AddSeconds(15)' in media.MOUNT_SCRIPT
        result = run_script('default { }', script=media.MOUNT_SCRIPT.replace('AddSeconds(15)', 'AddSeconds(1)'))
        assert (result.returncode, result.stdout.strip()) == (0, ''), result.stderr

    def test_script_reports_an_image_that_cannot_be_mounted():
        result = run_script("default { [pscustomobject]@{ DriveLetter = [char]'E' } }", mount="throw 'file is corrupt'")
        assert result.returncode != 0 and not result.stdout.strip()
        assert 'file is corrupt' in result.stderr


@pytest.mark.parametrize('answer, root, message', [
    ((0, 'E\n', ''), 'E:\\', 'as drive E:'),
    ((0, '\n', ''), None, 'gave it no drive letter'),
    ((1, '', 'file is corrupt\n'), None, 'file is corrupt'),
    ((1, '', ''), None, 'stopped with status 1'),
])
def test_mount_result_and_message(monkeypatch, answer, root, message):
    shown = []
    def run(command, **kwargs):
        assert command[-1] is media.MOUNT_SCRIPT and kwargs['input'] == 'disc.iso\n'
        return SimpleNamespace(returncode=answer[0], stdout=answer[1], stderr=answer[2])
    monkeypatch.setattr(media, 'os', SimpleNamespace(name='nt'))
    monkeypatch.setattr(media, 'subprocess', SimpleNamespace(run=run))
    monkeypatch.setattr(media, 'messagebox', SimpleNamespace(
        showinfo=lambda title, text: shown.append(text), showerror=lambda title, text: shown.append(text)))
    host = SimpleNamespace(_log=lambda text: None)
    found = media.MediaMixin._mount_disc_image(host, Path('disc.iso'))
    assert found == (Path(root) if root else None)
    assert len(shown) == 1 and message in shown[0]


def test_script_needs_no_command_line_escaping():
    assert '"' not in media.MOUNT_SCRIPT
