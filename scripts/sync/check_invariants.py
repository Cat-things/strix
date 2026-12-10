#!/usr/bin/env python3
"""Check that the Cat-things fork's hardening survived a change.

The upstream-sync workflow runs this after merging usestrix/strix, from the
copy on the fork's main branch, so a merge (or the model resolving it) cannot
weaken the check it is judged by. It only reads files: no project code is
imported or run, so it is safe to run with write credentials.

    python3 check_invariants.py [REPO_ROOT]

Exit status 0 means every invariant holds; otherwise each violation is
printed and the status is 1.
"""

from __future__ import annotations

import ast
import re
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path


# litellm releases that must never be pinned (1.107.0 was poisoned).
BLOCKED_LITELLM = frozenset({"1.107.0"})

Check = Callable[[Path], list[str]]
_CHECKS: list[Check] = []


def check(fn: Check) -> Check:
    _CHECKS.append(fn)
    return fn


def _read(root: Path, rel: str) -> str | None:
    path = root / rel
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None


def _missing(rel: str) -> list[str]:
    return [f"{rel}: file is missing"]


@check
def litellm_is_exactly_pinned(root: Path) -> list[str]:
    raw = _read(root, "pyproject.toml")
    if raw is None:
        return _missing("pyproject.toml")
    deps = tomllib.loads(raw).get("project", {}).get("dependencies", [])
    specs = [d for d in deps if re.match(r"\s*litellm\b(?!-)", d)]
    if len(specs) != 1:
        return [f"pyproject.toml: expected one litellm requirement, found {specs!r}"]
    match = re.fullmatch(r"\s*litellm\s*==\s*([0-9][0-9A-Za-z.+-]*)\s*", specs[0])
    if not match:
        return [f"pyproject.toml: litellm must be an exact == pin, got {specs[0]!r}"]
    version = match.group(1)
    problems = []
    if version in BLOCKED_LITELLM:
        problems.append(f"pyproject.toml: litellm {version} is a blocked (poisoned) release")
    lock = _read(root, "uv.lock")
    if lock is None:
        return [*problems, *_missing("uv.lock")]
    locked = re.findall(r'\[\[package\]\]\nname = "litellm"\nversion = "([^"]+)"', lock)
    if locked != [version]:
        problems.append(f"uv.lock: litellm is locked at {locked!r}, pyproject pins {version}")
    return problems


def _field_defaults(source: str, class_name: str) -> dict[str, object]:
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            defaults: dict[str, object] = {}
            for stmt in node.body:
                if not (isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)):
                    continue
                value = stmt.value
                if isinstance(value, ast.Call) and getattr(value.func, "id", None) == "Field":
                    for kw in value.keywords:
                        if kw.arg == "default" and isinstance(kw.value, ast.Constant):
                            defaults[stmt.target.id] = kw.value.value
            return defaults
    return {}


@check
def secure_settings_defaults(root: Path) -> list[str]:
    rel = "strix/config/settings.py"
    source = _read(root, rel)
    if source is None:
        return _missing(rel)
    expected = {
        "TelemetrySettings": {"enabled": False},
        "SecuritySettings": {
            "injection_guard": True,
            "source_mount": "snapshot",
            "sandbox_host_access": "auto",
        },
    }
    problems = []
    for cls, fields in expected.items():
        actual = _field_defaults(source, cls)
        for name, want in fields.items():
            if actual.get(name, "<missing>") != want:
                got = actual.get(name, "<missing>")
                problems.append(f"{rel}: {cls}.{name} default must be {want!r}, got {got!r}")
    return problems


def _require(root: Path, rel: str, needles: dict[str, str]) -> list[str]:
    source = _read(root, rel)
    if source is None:
        return _missing(rel)
    return [f"{rel}: {why}" for needle, why in needles.items() if needle not in source]


@check
def injection_guard_is_wired(root: Path) -> list[str]:
    problems = _require(
        root,
        "strix/tools/injection_guard.py",
        {
            "def guard_result(": "guard_result() is gone",
            "TRUSTED_TOOLS": "TRUSTED_TOOLS is gone",
            "def neutralize(": "neutralize() is gone",
        },
    )
    factory_rel = "strix/agents/factory.py"
    factory = _read(root, factory_rel)
    if factory is None:
        return [*problems, *_missing(factory_rel)]
    if "from strix.tools.injection_guard import guard_result" not in factory:
        problems.append(f"{factory_rel}: guard_result is no longer imported")
    if factory.count("guard_result(") < 4:
        problems.append(
            f"{factory_rel}: tool results are no longer guarded on every path "
            f"(found {factory.count('guard_result(')} guard_result calls, expected 4+)"
        )
    problems += _require(
        root,
        "strix/agents/prompts/system_prompt.jinja",
        {"<untrusted_input_handling>": "the untrusted-input section was removed"},
    )
    problems += _require(
        root,
        "strix/llm/compaction.py",
        {"untrusted_output": "compaction no longer treats envelope content as data"},
    )
    return problems


@check
def sandbox_boundary(root: Path) -> list[str]:
    return [
        *_require(
            root,
            "strix/runtime/docker_client.py",
            {
                "def _apply_host_gateway(": "host gateway gating was removed",
                "host_access_enabled()": "host gateway is no longer gated",
                "def _firewall_network(": "firewalled network auto-join was removed",
            },
        ),
        *_require(
            root,
            "strix/runtime/session_manager.py",
            {
                "def snapshot_source(": "source snapshots were removed",
                'security_settings().source_mount == "snapshot"': "snapshot mode is not honoured",
            },
        ),
    ]


@check
def installer_verifies_downloads(root: Path) -> list[str]:
    rel = "scripts/install.sh"
    problems = _require(
        root,
        rel,
        {
            'verify_checksum "$filename"': "downloads are no longer checksum-verified",
            "STRIX_ALLOW_UNVERIFIED": "the unverified-install guard is gone",
        },
    )
    source = _read(root, rel) or ""
    if re.search(r"^\s*(?:if\s+)?rm -f \"\$(?:which_strix|path)\"", source, re.MULTILINE):
        problems.append(f"{rel}: the installer deletes other strix installs again")
    return problems + _require(
        root,
        ".github/workflows/build-release.yml",
        {"SHA256SUMS": "releases no longer publish SHA256SUMS"},
    )


@check
def sandbox_image_is_pinned(root: Path) -> list[str]:
    rel = "containers/Dockerfile"
    source = _read(root, rel)
    if source is None:
        return _missing(rel)
    problems = []
    lines = [
        (n, line)
        for n, line in enumerate(source.splitlines(), 1)
        if not line.lstrip().startswith("#")
    ]
    for n, line in lines:
        if "@latest" in line:
            problems.append(f"{rel}:{n}: unpinned @latest install")
        if re.search(r"\bpipx (?:install|inject)\b", line):
            problems.append(f"{rel}:{n}: unpinned pipx install")
        if re.search(r"(?<!uv )\bpip3? install\b", line):
            problems.append(f"{rel}:{n}: pip install outside uv's pinned resolution")
        piped = re.search(r"\|\s*(?:ba)?sh\b", line)
        if piped and "trufflehog/v${TRUFFLEHOG_VERSION}/" not in line:
            problems.append(f"{rel}:{n}: script piped to a shell")
        if re.search(r"\bgit clone\b", line):
            follow = "".join(text for m, text in lines if n <= m <= n + 2)
            if "rev-parse HEAD" not in follow:
                problems.append(f"{rel}:{n}: git clone without a verified commit")
    return problems


def run(root: Path) -> list[str]:
    problems: list[str] = []
    for fn in _CHECKS:
        try:
            problems.extend(fn(root))
        except Exception as exc:  # noqa: BLE001 - a broken check is a failed check
            problems.append(f"{fn.__name__}: could not check ({type(exc).__name__}: {exc})")
    return problems


def main(argv: list[str]) -> int:
    root = Path(argv[1] if len(argv) > 1 else ".").resolve()
    problems = run(root)
    out = sys.stdout
    if problems:
        out.write(f"Fork invariants violated ({len(problems)}):\n")
        for problem in problems:
            out.write(f"  - {problem}\n")
        return 1
    out.write(f"Fork invariants hold ({len(_CHECKS)} checks).\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
