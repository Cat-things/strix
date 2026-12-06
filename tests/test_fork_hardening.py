"""Security defaults of the Cat-things fork: telemetry, source snapshots, host access."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from strix.config import loader
from strix.interface.utils import rewrite_localhost_targets, targets_reference_local_host
from strix.runtime import host_access
from strix.runtime import session_manager as sm


@pytest.fixture(autouse=True)
def _fresh_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("STRIX_TELEMETRY", "STRIX_SOURCE_MOUNT", "STRIX_SANDBOX_HOST_ACCESS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(loader, "_override", None)
    monkeypatch.setattr(loader, "_DEFAULT_PATH", tmp_path / "no-config.json")
    monkeypatch.setattr(loader, "_cached", None)
    host_access.reset_host_access_request()


def _reload(monkeypatch: pytest.MonkeyPatch, **env: str) -> None:
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(loader, "_cached", None)


def test_telemetry_is_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    assert loader.load_settings().telemetry.enabled is False
    _reload(monkeypatch, STRIX_TELEMETRY="1")
    assert loader.load_settings().telemetry.enabled is True


def _tree(tmp_path: Path) -> tuple[Path, Path]:
    outside = tmp_path / "outside-secret.txt"
    outside.write_text("host secret")
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "app.py").write_text("print('hi')\n")
    (repo / "link-out").symlink_to(outside)
    (repo / "link-in").symlink_to("app.py")
    if hasattr(os, "mkfifo"):
        os.mkfifo(repo / "pipe")
    return repo, outside


def _local(repo: Path) -> list[dict[str, Any]]:
    return [{"source_path": str(repo), "workspace_subdir": "repo", "protect_metadata": True}]


def test_snapshot_mounts_a_copy_not_the_real_tree(tmp_path: Path) -> None:
    repo, outside = _tree(tmp_path)

    mounts = sm.build_bind_mounts(_local(repo))

    assert len(mounts) == 1
    mount = mounts[0]
    copy = Path(mount["source"])
    assert mount["target"] == "/workspace/repo"
    assert mount["read_only"] is False
    assert copy != repo.resolve()
    assert (copy / "app.py").read_text() == "print('hi')\n"
    # Links stay links; the outward one is not followed into the copy.
    assert (copy / "link-out").is_symlink()
    assert (copy / "link-out").readlink() == outside
    assert (copy / "link-in").is_symlink()
    assert not (copy / "pipe").exists()

    (copy / "app.py").write_text("tampered")
    assert (repo / "app.py").read_text() == "print('hi')\n"

    sm._cleanup_snapshots()
    assert not copy.exists()
    assert repo.exists()


def test_live_mode_mounts_the_real_tree_with_protected_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _ = _tree(tmp_path)
    _reload(monkeypatch, STRIX_SOURCE_MOUNT="live")

    mounts = sm.build_bind_mounts(_local(repo))

    assert mounts[0]["source"] == str(repo.resolve())
    assert {
        "source": str(repo.resolve() / ".git"),
        "target": "/workspace/repo/.git",
        "read_only": True,
    } in mounts


def test_read_only_sources_are_mounted_directly(tmp_path: Path) -> None:
    repo, _ = _tree(tmp_path)
    sources = [{**_local(repo)[0], "read_only": True}]

    mounts = sm.build_bind_mounts(sources)

    assert mounts == [
        {"source": str(repo.resolve()), "target": "/workspace/repo", "read_only": True}
    ]


def test_host_access_auto_follows_localhost_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    assert host_access.host_access_enabled() is False

    targets = [{"type": "web_application", "details": {"target_url": "http://localhost:3000"}}]
    assert targets_reference_local_host(targets)
    assert rewrite_localhost_targets(targets, "host.docker.internal") is True
    assert targets[0]["details"]["target_url"] == "http://host.docker.internal:3000"

    host_access.request_host_access()
    assert host_access.host_access_enabled() is True

    _reload(monkeypatch, STRIX_SANDBOX_HOST_ACCESS="off")
    assert host_access.host_access_enabled() is False


def test_host_access_forced_on(monkeypatch: pytest.MonkeyPatch) -> None:
    _reload(monkeypatch, STRIX_SANDBOX_HOST_ACCESS="ON")
    assert host_access.host_access_enabled() is True


@pytest.mark.parametrize(
    ("details", "expected"),
    [
        ({"target_url": "https://example.com"}, False),
        ({"target_url": "https://notlocalhost.example"}, False),
        ({"target_path": "/home/u/localhost-app"}, False),
        ({"target_ip": "127.0.0.1"}, True),
        ({"base_urls": ["http://[::1]:8080/api"]}, True),
        ({"target_url": "http://host.docker.internal:8080"}, True),
    ],
)
def test_targets_reference_local_host(details: dict[str, Any], expected: bool) -> None:
    assert targets_reference_local_host([{"type": "x", "details": details}]) is expected


def test_remote_targets_are_not_rewritten() -> None:
    targets = [{"type": "web_application", "details": {"target_url": "https://example.com"}}]
    assert rewrite_localhost_targets(targets, "host.docker.internal") is False
