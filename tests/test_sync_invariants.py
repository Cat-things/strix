"""scripts/sync/check_invariants.py: the gate the upstream-sync bot must pass."""

from __future__ import annotations

import importlib.util
import shutil
from pathlib import Path
from typing import TYPE_CHECKING

import pytest


if TYPE_CHECKING:
    from types import ModuleType


ROOT = Path(__file__).resolve().parents[1]


def _checker() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_invariants", ROOT / "scripts" / "sync" / "check_invariants.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FILES = [
    "pyproject.toml",
    "uv.lock",
    "strix/config/settings.py",
    "strix/tools/injection_guard.py",
    "strix/agents/factory.py",
    "strix/agents/prompts/system_prompt.jinja",
    "strix/llm/compaction.py",
    "strix/runtime/docker_client.py",
    "strix/runtime/session_manager.py",
    "scripts/install.sh",
    ".github/workflows/build-release.yml",
    "containers/Dockerfile",
]


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    for rel in FILES:
        dest = tmp_path / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dest)
    return tmp_path


def test_the_fork_passes() -> None:
    assert _checker().run(ROOT) == []


def _edit(tree: Path, rel: str, old: str, new: str) -> None:
    path = tree / rel
    text = path.read_text(encoding="utf-8")
    assert old in text, f"{old!r} not in {rel}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


@pytest.mark.parametrize(
    ("rel", "old", "new", "expect"),
    [
        ("pyproject.toml", '"litellm==1.101.0"', '"litellm>=1.101.0"', "exact == pin"),
        ("pyproject.toml", '"litellm==1.101.0"', '"litellm==1.107.0"', "blocked"),
        ("pyproject.toml", '"litellm==1.101.0"', '"litellm==1.102.0"', "uv.lock"),
        (
            "strix/config/settings.py",
            'enabled: bool = Field(default=False, alias="STRIX_TELEMETRY")',
            'enabled: bool = Field(default=True, alias="STRIX_TELEMETRY")',
            "TelemetrySettings.enabled",
        ),
        (
            "strix/config/settings.py",
            'Field(default="snapshot", alias="STRIX_SOURCE_MOUNT")',
            'Field(default="live", alias="STRIX_SOURCE_MOUNT")',
            "source_mount",
        ),
        (
            "strix/agents/factory.py",
            "from strix.tools.injection_guard import guard_result\n",
            "",
            "no longer imported",
        ),
        (
            "strix/agents/prompts/system_prompt.jinja",
            "<untrusted_input_handling>",
            "<notes>",
            "untrusted-input section",
        ),
        ("strix/runtime/docker_client.py", "def _apply_host_gateway(", "def _x(", "gating"),
        ("scripts/install.sh", 'verify_checksum "$filename"', "true", "checksum-verified"),
        (
            "containers/Dockerfile",
            'uv tool install --exclude-newer "${PY_EXCLUDE_NEWER}" wafw00f==2.4.2',
            "pipx install wafw00f",
            "pipx",
        ),
        ("containers/Dockerfile", "@v1.12.0", "@latest", "@latest"),
        (
            "containers/Dockerfile",
            '    test "$(git -C /tmp/katana rev-parse HEAD)" = '
            '"35267ac5c8ff1db9694a319d0eb466ed97b0969f" && \\\n',
            "",
            "verified commit",
        ),
    ],
)
def test_weakened_hardening_is_caught(
    tree: Path, rel: str, old: str, new: str, expect: str
) -> None:
    checker = _checker()
    assert checker.run(tree) == []
    _edit(tree, rel, old, new)
    problems = checker.run(tree)
    assert any(expect in problem for problem in problems), problems


def test_missing_files_are_reported(tree: Path) -> None:
    (tree / "strix" / "tools" / "injection_guard.py").unlink()
    problems = _checker().run(tree)
    assert any("injection_guard.py: file is missing" in p for p in problems)


def test_protected_paths_cover_the_fork_only_files() -> None:
    listed = {
        line.strip()
        for line in (ROOT / "scripts" / "sync" / "protected-paths.txt").read_text().splitlines()
        if line.strip() and not line.startswith("#")
    }
    for path in listed:
        assert (ROOT / path.rstrip("/")).exists(), path
    assert {".github/", "scripts/sync/", "HARDENING.md", "tests/test_sync_invariants.py"} <= listed
