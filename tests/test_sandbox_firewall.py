"""scripts/sandbox-firewall.sh (dry run) and the sandbox's use of its network."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from docker import errors as docker_errors

from strix.runtime import docker_client


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "sandbox-firewall.sh"

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="the firewall script is Linux only"
)


@pytest.fixture
def fake_bin(tmp_path: Path) -> Path:
    """docker/iptables stand-ins: no network yet, no rules yet."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text("#!/bin/sh\nexit 1\n")
    (bin_dir / "iptables").write_text("#!/bin/sh\nexit 1\n")
    for tool in bin_dir.iterdir():
        tool.chmod(0o755)
    return bin_dir


def _run(fake_bin: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {"PATH": f"{fake_bin}:/usr/bin:/bin"}
    return subprocess.run(  # noqa: S603
        ["/bin/bash", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def test_up_dry_run_builds_network_and_rules(fake_bin: Path) -> None:
    result = _run(
        fake_bin,
        "up",
        "--allow-port",
        "3000",
        "--allow-port",
        "5353/udp",
        "--block-lan",
        "--allow-cidr",
        "192.168.1.50/32",
        "--dry-run",
    )

    assert result.returncode == 0, result.stderr
    out = result.stdout
    assert "docker network create --driver bridge --label strix.sandbox.firewall=1" in out
    assert "com.docker.network.bridge.name=strix0" in out
    assert "-A STRIX-SANDBOX-IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" in out
    assert "-A STRIX-SANDBOX-IN -p tcp --dport 3000 -j ACCEPT" in out
    assert "-A STRIX-SANDBOX-IN -p udp --dport 5353 -j ACCEPT" in out
    assert "-A STRIX-SANDBOX-IN -p tcp -j REJECT --reject-with tcp-reset" in out
    assert "-I INPUT 1 -i strix0 -j STRIX-SANDBOX-IN" in out
    assert "-A STRIX-SANDBOX-FWD -d 192.168.1.50/32 -j RETURN" in out
    assert "-A STRIX-SANDBOX-FWD -d 169.254.0.0/16 -j REJECT" in out
    assert "-A STRIX-SANDBOX-FWD -d 192.168.0.0/16 -j REJECT" in out
    # No DOCKER-USER chain in the fake, so it hooks FORWARD.
    assert "-I FORWARD 1 -i strix0 -j STRIX-SANDBOX-FWD" in out
    # The exception comes before the blanket LAN reject.
    assert out.index("192.168.1.50/32") < out.index("-d 192.168.0.0/16")


def test_up_without_block_lan_leaves_lan_open(fake_bin: Path) -> None:
    out = _run(fake_bin, "up", "--dry-run").stdout
    assert "169.254.0.0/16" in out
    assert "10.0.0.0/8" not in out
    assert "--dport" not in out


@pytest.mark.parametrize(
    "args",
    [
        ("up", "--allow-port", "0"),
        ("up", "--allow-port", "70000"),
        ("up", "--allow-port", "80/icmp"),
        ("up", "--allow-port"),
        ("up", "--allow-cidr", "10.0.0.0/33"),
        ("up", "--allow-cidr", "300.1.1.1/8"),
        ("up", "--allow-cidr", "evil; rm -rf /"),
        ("up", "--bogus"),
    ],
)
def test_rejects_bad_arguments(fake_bin: Path, args: tuple[str, ...]) -> None:
    result = _run(fake_bin, *args, "--dry-run")
    assert result.returncode != 0
    assert "sandbox-firewall:" in result.stderr


def test_up_needs_root_without_dry_run(fake_bin: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("running as root")
    result = _run(fake_bin, "up")
    assert result.returncode != 0
    assert "sudo" in result.stderr


def test_down_dry_run_removes_rules_and_network(fake_bin: Path) -> None:
    result = _run(fake_bin, "down", "--remove-network", "--dry-run")
    assert result.returncode == 0, result.stderr
    assert "-X STRIX-SANDBOX-IN" in result.stdout
    assert "-X STRIX-SANDBOX-FWD" in result.stdout
    assert "docker network rm strix-sandbox" in result.stdout


class _Networks:
    def __init__(self, labels: dict[str, str] | None) -> None:
        self._labels = labels

    def get(self, name: str) -> Any:
        if self._labels is None:
            raise docker_errors.NotFound("no such network")
        return type("Net", (), {"attrs": {"Name": name, "Labels": self._labels}})()


class _Docker:
    def __init__(self, labels: dict[str, str] | None) -> None:
        self.networks = _Networks(labels)


def test_sandbox_joins_the_firewalled_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STRIX_DOCKER_SANDBOX_NETWORK", raising=False)
    assert docker_client._firewall_network(_Docker({"strix.sandbox.firewall": "1"})) == (
        "strix-sandbox"
    )
    assert docker_client._firewall_network(_Docker({})) is None
    assert docker_client._firewall_network(_Docker(None)) is None


def test_explicit_network_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_DOCKER_SANDBOX_NETWORK", "my-net")
    client = object.__new__(docker_client.StrixDockerSandboxClient)
    client.docker_client = _Docker({"strix.sandbox.firewall": "1"})  # type: ignore[assignment]
    assert client._resolved_network() == "my-net"


def test_network_option_drops_published_ports() -> None:
    kwargs: dict[str, Any] = {"ports": {"48080/tcp": ("127.0.0.1", None)}}
    docker_client._apply_sandbox_network(kwargs, "strix-sandbox")
    assert kwargs == {"network": "strix-sandbox"}
