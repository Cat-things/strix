"""scripts/setup.sh (Linux/macOS) and scripts/setup.ps1 (Windows)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SETUP_SH = ROOT / "scripts" / "setup.sh"
SETUP_PS1 = ROOT / "scripts" / "setup.ps1"

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only")

OS_RELEASES = {
    "debian": ('ID=debian\nVERSION_ID="13"\n', "apt-get install"),
    "ubuntu": ('ID=ubuntu\nID_LIKE=debian\nVERSION_ID="26.04"\n', "apt-get install"),
    "raspbian": ('ID=raspbian\nID_LIKE=debian\nVERSION_ID="12"\n', "apt-get install"),
    "mint": ('ID=linuxmint\nID_LIKE="ubuntu debian"\n', "apt-get install"),
    "arch": ("ID=arch\n", "pacman -Sy --needed"),
    "endeavouros": ("ID=endeavouros\nID_LIKE=arch\n", "pacman -Sy --needed"),
    "cachyos": ("ID=cachyos\nID_LIKE=arch\n", "pacman -Sy --needed"),
    "fedora": ("ID=fedora\nVERSION_ID=43\n", "dnf install"),
    "rocky": ('ID="rocky"\nID_LIKE="rhel centos fedora"\n', "dnf install"),
    "opensuse": ('ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n', "zypper"),
    "alpine": ("ID=alpine\n", "apk add"),
}


def _run_sh(tmp_path: Path, *args: str, os_release: str = "") -> subprocess.CompletedProcess[str]:
    release = tmp_path / "os-release"
    release.write_text(os_release)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path / "home"),
        "STRIX_SETUP_OS_RELEASE": str(release),
    }
    return subprocess.run(  # noqa: S603
        ["/bin/bash", str(SETUP_SH), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=60,
    )


@linux_only
@pytest.mark.skipif(os.geteuid() != 0 and not shutil.which("sudo"), reason="needs root or sudo")
@pytest.mark.parametrize("distro", sorted(OS_RELEASES))
def test_dry_run_uses_the_distros_package_manager(tmp_path: Path, distro: str) -> None:
    release, expected = OS_RELEASES[distro]
    result = _run_sh(
        tmp_path, "--dry-run", "--yes", "--dir", str(tmp_path / "strix"), os_release=release
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert expected in result.stdout
    assert "uv sync --frozen --no-dev --no-editable" in result.stdout
    assert "Dry run finished" in result.stdout
    assert not (tmp_path / "strix").exists()


@linux_only
def test_unknown_distro_still_installs_the_fork(tmp_path: Path) -> None:
    result = _run_sh(
        tmp_path, "--dry-run", "--no-docker", "--dir", str(tmp_path / "x"), os_release="ID=nix\n"
    )
    assert result.returncode == 0, result.stderr
    assert "No supported package manager" in result.stderr
    assert "uv sync --frozen" in result.stdout


@linux_only
@pytest.mark.parametrize(
    "args",
    [
        ("--ref", "main; rm -rf ~"),
        ("--ref", "-uhelper"),
        ("--ref", "$(id)"),
        ("--repo", "file:///etc/passwd"),
        ("--bogus",),
    ],
)
def test_rejects_bad_arguments(tmp_path: Path, args: tuple[str, ...]) -> None:
    result = _run_sh(tmp_path, *args, "--dry-run")
    assert result.returncode != 0


@linux_only
def test_raspberry_pi_32_bit_warning_mentions_64_bit_os() -> None:
    text = SETUP_SH.read_text()
    assert "armv7l" in text
    assert "64-bit OS" in text


def test_setup_sh_is_bash_3_2_compatible() -> None:
    """macOS ships bash 3.2: no mapfile, associative arrays or case-modifying expansions."""
    text = SETUP_SH.read_text()
    for construct in ("mapfile", "readarray", "declare -A", "${REF,,}", "${REF^^}", "|&"):
        assert construct not in text, construct


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="needs PowerShell")
def test_setup_ps1_parses() -> None:
    script = (
        "$errors = $null; $tokens = $null; "
        "[void][System.Management.Automation.Language.Parser]::ParseFile("
        f"'{SETUP_PS1}', [ref]$tokens, [ref]$errors); "
        "if ($errors) { $errors | ForEach-Object { $_.Message }; exit 1 }"
    )
    result = subprocess.run(  # noqa: S603
        ["pwsh", "-NoProfile", "-Command", script],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_setup_ps1_verifies_downloads_and_validates_input() -> None:
    text = SETUP_PS1.read_text()
    assert "Save-Verified" in text
    assert "Get-FileHash -Algorithm SHA256" in text
    assert '$Ref -notmatch "^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$"' in text
    assert "--frozen --no-dev --no-editable" in text
