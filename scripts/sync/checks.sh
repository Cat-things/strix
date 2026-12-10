#!/usr/bin/env bash
# Checks a merged tree for the upstream-sync workflow.
#
#   checks.sh BASE_SHA TOOLS_DIR LOG_FILE
#
# BASE_SHA   the fork's main before the merge
# TOOLS_DIR  trusted copies of scripts/sync/ taken from BASE_SHA
# LOG_FILE   where the findings go (fed to Claude on a fix round, and to the PR)
#
# Exit 0 when the tree is mergeable. Tests that already fail on BASE_SHA
# don't count against the merge: only new failures do.

set -uo pipefail

base=$1
tools=$2
log=$3
tmp=$(mktemp -d)
status=0
: > "$log"

note() { printf '%s\n' "$@" >> "$log"; }
fail() { status=1; note "$@"; }

run_step() {  # run_step NAME COMMAND...: record output of a failing command
    local name=$1 out
    shift
    if ! out=$("$@" 2>&1); then
        fail "## $name failed" '```' "$(printf '%s\n' "$out" | tail -n 80)" '```'
    fi
}

# 1. No conflict markers left anywhere.
if markers=$(git grep -nE '^(<<<<<<<|>>>>>>>)( |$)' -- . 2>/dev/null) && [[ -n $markers ]]; then
    fail "## Conflict markers left" '```' "$(printf '%s\n' "$markers" | head -n 40)" '```'
fi

# 2. Fork-only files are untouched.
changed_protected=()
while IFS= read -r path; do
    [[ -z $path || $path == \#* ]] && continue
    if [[ -n $(git diff --name-only "$base" -- "$path") || -n $(git status --porcelain -- "$path") ]]; then
        changed_protected+=("$path")
    fi
done < "$tools/protected-paths.txt"
if ((${#changed_protected[@]})); then
    fail "## Protected fork files changed" "${changed_protected[@]/#/- }"
fi

# 3. The fork's hardening survived (trusted copy of the checker).
run_step "Fork invariants" python3 "$tools/check_invariants.py" .

# 4. Lockfile, lint, types, security lint.
run_step "uv lock --check" uv lock --check
run_step "ruff check" uv run --frozen ruff check .
run_step "ruff format --check" uv run --frozen ruff format --check .
run_step "mypy" uv run --frozen mypy strix/
run_step "bandit" uv run --frozen bandit -q -r strix/ -c pyproject.toml

# 5. Tests: only failures that don't already happen on the base count.
failures() {  # failures JUNIT_XML: one "classname::name" per failed or errored test
    python3 - "$1" <<'PY'
import sys
import xml.etree.ElementTree as ET
try:
    root = ET.parse(sys.argv[1]).getroot()
except (OSError, ET.ParseError):
    sys.exit(0)
for case in root.iter("testcase"):
    if case.find("failure") is not None or case.find("error") is not None:
        print(f"{case.get('classname')}::{case.get('name')}")
PY
}

# SYNC_PYTEST_ARGS narrows the run (handy when testing this script locally).
# shellcheck disable=SC2086
timeout 1800 uv run --frozen pytest -q -p no:cacheprovider --junitxml="$tmp/merged.xml" \
    ${SYNC_PYTEST_ARGS:-} > "$tmp/pytest.log" 2>&1
rc=$?
if ((rc == 124)); then
    fail "## pytest timed out after 30 minutes" '```' "$(tail -n 40 "$tmp/pytest.log")" '```'
elif ((rc != 0)); then
    failures "$tmp/merged.xml" | sort -u > "$tmp/merged-failed.txt"
    if [[ ! -s $tmp/merged-failed.txt ]]; then
        fail "## pytest failed before running tests" '```' "$(tail -n 60 "$tmp/pytest.log")" '```'
    else
        # Re-run the affected test files on the base to tell new failures from old ones.
        mapfile -t files < <(cut -d: -f1 "$tmp/merged-failed.txt" | cut -d. -f1-2 | sort -u | tr . /)
        git worktree add -q --detach "$tmp/base" "$base"
        (
            cd "$tmp/base" || exit 1
            uv sync --frozen -q >/dev/null 2>&1
            existing=()
            for f in "${files[@]}"; do [[ -f "$f.py" ]] && existing+=("$f.py"); done
            if ((${#existing[@]})); then
                timeout 900 uv run --frozen pytest -q -p no:cacheprovider \
                    --junitxml="$tmp/base.xml" "${existing[@]}" >/dev/null 2>&1
            fi
        )
        failures "$tmp/base.xml" | sort -u > "$tmp/base-failed.txt"
        git worktree remove --force "$tmp/base" >/dev/null 2>&1 || true
        comm -23 "$tmp/merged-failed.txt" "$tmp/base-failed.txt" > "$tmp/new-failed.txt"
        if [[ -s $tmp/new-failed.txt ]]; then
            # Re-run just the new failures for a focused traceback.
            mapfile -t new_ids < <(sed -E 's#^([^:]+)::#\1::#' "$tmp/new-failed.txt" \
                | awk -F'::' '{ n = split($1, p, "."); f = p[1] "/" p[2] ".py"; c = "";
                                for (i = 3; i <= n; i++) c = c "::" p[i]; print f c "::" $2 }' | head -n 20)
            detail=$(timeout 600 uv run --frozen pytest -q -p no:cacheprovider --tb=short "${new_ids[@]}" 2>&1 | tail -n 120)
            fail "## New test failures (they pass on the fork's main)" \
                "$(sed 's/^/- /' "$tmp/new-failed.txt" | head -n 50)" '' '```' "$detail" '```'
        else
            note "## pytest: $(wc -l < "$tmp/merged-failed.txt") failing tests, all already failing on main"
        fi
    fi
fi

rm -rf "$tmp"
if ((status == 0)); then
    note "All checks passed."
fi
exit "$status"
