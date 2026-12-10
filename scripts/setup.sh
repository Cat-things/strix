#!/usr/bin/env bash
# Set up the Cat-things Strix fork on Linux or macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/Cat-things/strix/main/scripts/setup.sh -o setup.sh
#   less setup.sh            # read it first
#   bash setup.sh            # or: bash setup.sh --help
#
# Or from a checkout:  bash scripts/setup.sh
#
# Installs what Strix needs (git, Docker, uv, Go), installs the fork from its
# lockfile (so litellm stays pinned), and puts a `strix` launcher in
# ~/.local/bin. Safe to run again: it updates in place.
#
# Linux: Debian, Ubuntu, Raspberry Pi OS, Mint, Pop!_OS, Kali, Arch, EndeavourOS,
# Manjaro, CachyOS, Fedora, RHEL/Rocky/Alma, openSUSE, Alpine (best effort).
# macOS: needs Homebrew.
#
# Written for bash 3.2 (what macOS ships).

set -euo pipefail

REPO_URL="https://github.com/Cat-things/strix.git"
REF="main"
INSTALL_DIR=""
WITH_DOCKER=1
WITH_SBX=0
WITH_FIREWALL=0
USE_COLIMA=0
ASSUME_YES=0
DRY_RUN=0

# Pinned fallbacks for systems whose package manager lacks uv or a new enough Go.
UV_VERSION="0.13.10"
GO_VERSION="1.27.5"
GO_MIN_MINOR=21   # Go 1.21+ fetches the toolchain the TUI's go.mod asks for

BIN_DIR="${HOME}/.local/bin"
ORIGINAL_PATH=$PATH
# Tests point this at sample files to check distro detection.
OS_RELEASE_FILE=${STRIX_SETUP_OS_RELEASE:-/etc/os-release}
TOOLS_DIR="${HOME}/.local/share/strix-fork-tools"

if [ -t 1 ]; then
    BOLD=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; NC=$'\033[0m'
else
    BOLD=""; DIM=""; RED=""; GREEN=""; YELLOW=""; NC=""
fi

say()  { printf '%s\n' "${BOLD}==>${NC} $*"; }
ok()   { printf '%s\n' "${GREEN}✓${NC} $*"; }
warn() { printf '%s\n' "${YELLOW}!${NC} $*" >&2; }
die()  { printf '%s\n' "${RED}✗ $*${NC}" >&2; exit 1; }
has()  { command -v "$1" >/dev/null 2>&1; }

usage() {
    cat <<EOF
Usage: bash setup.sh [options]

  --dir DIR        where to put the fork (default: this checkout, or ~/.local/share/strix-fork)
  --ref REF        branch, tag or full commit SHA to install (default: main)
  --repo URL       git URL to install from (default: $REPO_URL)
  --no-docker      don't install or configure Docker
  --colima         macOS: use Colima instead of Docker Desktop
  --with-sbx       also install Docker Sandboxes (sbx) where a package exists
  --firewall       Linux: turn on the sandbox firewall (scripts/sandbox-firewall.sh up)
  -y, --yes        don't ask before installing packages
  --dry-run        show what would run, change nothing
  -h, --help       this help
EOF
}

# Commands that change the system go through run so --dry-run can show them.
run() {
    if [ "$DRY_RUN" = 1 ]; then
        printf '%s\n' "${DIM}+ $*${NC}"
    else
        "$@"
    fi
}

SUDO=""
need_root() {
    if [ "$(id -u)" = 0 ]; then
        SUDO=""
    elif has sudo; then
        SUDO="sudo"
    elif has doas; then
        SUDO="doas"
    else
        die "Installing packages needs root, and neither sudo nor doas is available."
    fi
}
as_root() { if [ -n "$SUDO" ]; then run "$SUDO" "$@"; else run "$@"; fi; }

confirm() {
    [ "$ASSUME_YES" = 1 ] || [ "$DRY_RUN" = 1 ] && return 0
    if [ ! -t 0 ]; then
        die "Not interactive: re-run with --yes to allow: $*"
    fi
    printf '%s [Y/n] ' "$*"
    read -r reply
    case "$reply" in n|N|no|NO) return 1 ;; *) return 0 ;; esac
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dir) [ $# -ge 2 ] || die "--dir needs a path"; INSTALL_DIR=$2; shift 2 ;;
        --ref) [ $# -ge 2 ] || die "--ref needs a value"; REF=$2; shift 2 ;;
        --repo) [ $# -ge 2 ] || die "--repo needs a URL"; REPO_URL=$2; shift 2 ;;
        --no-docker) WITH_DOCKER=0; shift ;;
        --colima) USE_COLIMA=1; shift ;;
        --with-sbx) WITH_SBX=1; shift ;;
        --firewall) WITH_FIREWALL=1; shift ;;
        -y|--yes) ASSUME_YES=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1 (see --help)" ;;
    esac
done

case "$REF" in
    -*|*[!A-Za-z0-9._/-]*) die "--ref may only contain letters, digits and . _ / -" ;;
esac
case "$REPO_URL" in
    https://*|git@*) ;;
    *) die "--repo must be an https:// or git@ URL" ;;
esac

# ---------------------------------------------------------------- platform

OS=$(uname -s)
ARCH=$(uname -m)
DISTRO=""
DISTRO_LIKE=""
PKG=""

case "$OS" in
    Linux)
        if [ -r "$OS_RELEASE_FILE" ]; then
            # shellcheck disable=SC1090
            DISTRO=$(. "$OS_RELEASE_FILE" && printf '%s' "${ID:-}")
            # shellcheck disable=SC1090
            DISTRO_LIKE=$(. "$OS_RELEASE_FILE" && printf '%s' "${ID_LIKE:-}")
        fi
        case " $DISTRO $DISTRO_LIKE " in
            *" debian "*|*" ubuntu "*|*" raspbian "*) PKG=apt ;;
            *" arch "*|*" archlinux "*) PKG=pacman ;;
            *" fedora "*|*" rhel "*|*" centos "*) PKG=dnf ;;
            *" suse "*|*" opensuse "*|*" opensuse-leap "*|*" opensuse-tumbleweed "*) PKG=zypper ;;
            *" alpine "*) PKG=apk ;;
        esac
        ;;
    Darwin) PKG=brew ;;
    *) die "Unsupported OS: $OS. On Windows, use scripts/setup.ps1." ;;
esac

case "$ARCH" in
    x86_64|amd64) ARCH_GO=amd64; ARCH_UV=x86_64 ;;
    aarch64|arm64) ARCH_GO=arm64; ARCH_UV=aarch64 ;;
    armv7l|armv6l|armhf)
        ARCH_GO=armv6l; ARCH_UV=armv7
        warn "32-bit ARM detected ($ARCH). Strix installs, but its sandbox image only exists"
        warn "for amd64 and arm64, so scans won't run. On a Raspberry Pi, use the 64-bit OS."
        ;;
    *) ARCH_GO=""; ARCH_UV=""; warn "Unrecognised CPU architecture $ARCH; continuing best effort." ;;
esac

say "Platform: ${OS} ${DISTRO:-} (${ARCH}), package manager: ${PKG:-none found}"

# ---------------------------------------------------------------- helpers

sha256_of() {
    if has sha256sum; then sha256sum "$1" | awk '{print $1}'
    elif has shasum; then shasum -a 256 "$1" | awk '{print $1}'
    else die "Need sha256sum or shasum to verify downloads."
    fi
}

# download URL DEST EXPECTED_SHA256
download_verified() {
    local url=$1 dest=$2 expected=$3 actual
    run curl -fsSL --retry 3 -o "$dest" "$url"
    [ "$DRY_RUN" = 1 ] && return 0
    actual=$(sha256_of "$dest")
    if [ "$actual" != "$expected" ]; then
        rm -f "$dest"
        die "Checksum mismatch for $url (expected $expected, got $actual)"
    fi
}

go_minor() {  # prints the minor version of `go` on PATH, or nothing
    has go || return 0
    go env GOVERSION 2>/dev/null | sed -n 's/^go1\.\([0-9][0-9]*\).*/\1/p'
}

# ---------------------------------------------------------------- packages

install_packages() {
    local pkgs="git curl ca-certificates tar"
    local and_docker=""
    [ "$WITH_DOCKER" = 1 ] && and_docker=" and Docker"
    case "$PKG" in
        apt)
            need_root
            confirm "Install git, curl, Go${and_docker} with apt?" || return 0
            as_root env DEBIAN_FRONTEND=noninteractive apt-get update -q
            # shellcheck disable=SC2086
            as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q $pkgs golang-go
            if [ "$WITH_DOCKER" = 1 ] && ! has docker; then
                as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker.io
            fi
            ;;
        pacman)
            need_root
            confirm "Install git, curl, go, uv${and_docker} with pacman?" || return 0
            local extra="go uv"
            [ "$WITH_DOCKER" = 1 ] && extra="$extra docker"
            # shellcheck disable=SC2086
            as_root pacman -Sy --needed --noconfirm git curl ca-certificates tar $extra
            ;;
        dnf)
            need_root
            confirm "Install git, curl, golang${and_docker} with dnf?" || return 0
            # shellcheck disable=SC2086
            as_root dnf install -y $pkgs golang
            as_root dnf install -y uv 2>/dev/null || true
            if [ "$WITH_DOCKER" = 1 ] && ! has docker; then
                if [ "$DISTRO" = fedora ]; then
                    as_root dnf install -y moby-engine
                else
                    # RHEL and rebuilds don't ship Docker; use Docker's own repository.
                    as_root dnf install -y dnf-plugins-core
                    as_root dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
                    as_root dnf install -y docker-ce docker-ce-cli containerd.io
                fi
            fi
            ;;
        zypper)
            need_root
            confirm "Install git, curl, go${and_docker} with zypper?" || return 0
            local extra="go"
            [ "$WITH_DOCKER" = 1 ] && extra="$extra docker"
            # shellcheck disable=SC2086
            as_root zypper --non-interactive install $pkgs $extra
            ;;
        apk)
            need_root
            confirm "Install git, curl, go${and_docker} with apk?" || return 0
            local extra="go bash"
            [ "$WITH_DOCKER" = 1 ] && extra="$extra docker"
            # shellcheck disable=SC2086
            as_root apk add --no-cache $pkgs $extra
            warn "Alpine uses musl; some of Strix's Python wheels may need to build from source."
            ;;
        brew)
            if ! has brew; then
                die "Homebrew is required on macOS. Install it from https://brew.sh (read the script first), then re-run."
            fi
            confirm "Install git, go and uv with Homebrew?" || return 0
            run brew install git go uv
            if [ "$WITH_DOCKER" = 1 ] && ! has docker; then
                if [ "$USE_COLIMA" = 1 ]; then
                    run brew install colima docker
                else
                    confirm "Install Docker Desktop (brew cask)? Its license is free for personal use." \
                        && run brew install --cask docker
                fi
            fi
            ;;
        *)
            warn "No supported package manager found. Install git, curl, Docker and Go yourself;"
            warn "uv and Go are fetched below if they're missing."
            ;;
    esac
}

install_uv() {
    if has uv; then
        ok "uv $(uv --version | awk '{print $2}')"
        return
    fi
    [ -n "$ARCH_UV" ] || die "No uv build for $ARCH; install uv yourself (https://docs.astral.sh/uv/)."
    local target
    case "$OS" in
        Linux) target="uv-${ARCH_UV}-unknown-linux-gnu"; [ "$ARCH_UV" = armv7 ] && target="uv-armv7-unknown-linux-gnueabihf"
               [ "$PKG" = apk ] && target="uv-${ARCH_UV}-unknown-linux-musl" ;;
        Darwin) target="uv-${ARCH_UV}-apple-darwin" ;;
    esac
    say "Installing uv ${UV_VERSION} (checksum-verified release build)"
    local base="https://github.com/astral-sh/uv/releases/download/${UV_VERSION}"
    local tmp expected
    tmp=$(mktemp -d)
    if [ "$DRY_RUN" = 1 ]; then expected="<from ${target}.tar.gz.sha256>"
    else expected=$(curl -fsSL --retry 3 "$base/${target}.tar.gz.sha256" | awk '{print $1}')
    fi
    download_verified "$base/${target}.tar.gz" "$tmp/uv.tar.gz" "$expected"
    run mkdir -p "$BIN_DIR"
    run tar -xzf "$tmp/uv.tar.gz" -C "$tmp"
    run install -m 0755 "$tmp/$target/uv" "$tmp/$target/uvx" "$BIN_DIR/"
    rm -rf "$tmp"
    export PATH="$BIN_DIR:$PATH"
}

install_go() {
    local minor
    minor=$(go_minor)
    if [ -n "$minor" ] && [ "$minor" -ge "$GO_MIN_MINOR" ]; then
        ok "Go 1.$minor"
        return
    fi
    if [ -x "$TOOLS_DIR/go/bin/go" ]; then
        export PATH="$TOOLS_DIR/go/bin:$PATH"
        minor=$(go_minor)
        if [ -n "$minor" ] && [ "$minor" -ge "$GO_MIN_MINOR" ]; then ok "Go 1.$minor ($TOOLS_DIR/go)"; return; fi
    fi
    [ -n "$ARCH_GO" ] || die "No Go build for $ARCH; install Go 1.$GO_MIN_MINOR+ yourself."
    local goos
    case "$OS" in Linux) goos=linux ;; Darwin) goos=darwin ;; esac
    local file="go${GO_VERSION}.${goos}-${ARCH_GO}.tar.gz"
    say "Installing Go ${GO_VERSION} into $TOOLS_DIR (the system one is ${minor:+1.$minor, }too old or missing)"
    local tmp expected
    tmp=$(mktemp -d)
    if [ "$DRY_RUN" = 1 ]; then expected="<from ${file}.sha256>"
    else expected=$(curl -fsSL --retry 3 "https://dl.google.com/go/${file}.sha256" | awk '{print $1}')
    fi
    download_verified "https://dl.google.com/go/${file}" "$tmp/go.tar.gz" "$expected"
    run mkdir -p "$TOOLS_DIR"
    run rm -rf "$TOOLS_DIR/go"
    run tar -xzf "$tmp/go.tar.gz" -C "$TOOLS_DIR"
    rm -rf "$tmp"
    export PATH="$TOOLS_DIR/go/bin:$PATH"
}

setup_docker() {
    [ "$WITH_DOCKER" = 1 ] || return 0
    if [ "$OS" = Darwin ]; then
        if [ "$USE_COLIMA" = 1 ] && has colima; then
            colima status >/dev/null 2>&1 || run colima start
        fi
        if ! docker info >/dev/null 2>&1; then
            warn "Docker isn't running yet. Start Docker Desktop (or \`colima start\`) before scanning."
        fi
        return 0
    fi
    if ! has docker; then
        warn "Docker is missing; install it before scanning (or re-run without --no-docker)."
        return 0
    fi
    if has systemctl && [ -d /run/systemd/system ]; then
        need_root
        as_root systemctl enable --now docker >/dev/null 2>&1 || warn "Couldn't start the docker service."
    elif has rc-service; then
        need_root
        as_root rc-update add docker default >/dev/null 2>&1 || true
        as_root rc-service docker start >/dev/null 2>&1 || true
    fi
    if [ "$(id -u)" != 0 ] && ! id -nG 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
        if confirm "Add $(id -un) to the docker group? (members can control Docker, which is root-equivalent)"; then
            need_root
            as_root usermod -aG docker "$(id -un)"
            warn "Log out and back in (or run \`newgrp docker\`) for the docker group to apply."
        else
            warn "Without the docker group, Strix needs to run with access to the Docker socket."
        fi
    fi
}

install_sbx() {
    [ "$WITH_SBX" = 1 ] || return 0
    case "$PKG" in
        brew)
            say "Installing Docker Sandboxes (sbx)"
            run brew trust docker/tap 2>/dev/null || true
            run brew install docker/tap/sbx
            ;;
        *)
            warn "sbx: on Ubuntu it ships as the docker-sbx package in Docker's apt repository;"
            warn "other Linux distros: see https://docs.docker.com/ai/sandboxes/ . Skipping."
            ;;
    esac
}

# ---------------------------------------------------------------- the fork

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)
if [ -z "$INSTALL_DIR" ]; then
    if [ -n "$script_dir" ] && [ -f "$script_dir/../pyproject.toml" ] \
        && grep -q '^name = "strix-agent"' "$script_dir/../pyproject.toml" 2>/dev/null; then
        INSTALL_DIR=$(cd "$script_dir/.." && pwd)
        FROM_CHECKOUT=1
    else
        INSTALL_DIR="${HOME}/.local/share/strix-fork"
        FROM_CHECKOUT=0
    fi
else
    FROM_CHECKOUT=0
fi

fetch_fork() {
    if [ "$FROM_CHECKOUT" = 1 ]; then
        ok "Using this checkout: $INSTALL_DIR"
        return
    fi
    has git || die "git is missing."
    if [ -d "$INSTALL_DIR/.git" ]; then
        say "Updating $INSTALL_DIR to $REF"
        if [ -n "$(git -C "$INSTALL_DIR" status --porcelain 2>/dev/null)" ]; then
            die "$INSTALL_DIR has local changes; commit or stash them, or use --dir."
        fi
        run git -C "$INSTALL_DIR" fetch -q --depth 1 origin "$REF"
        run git -C "$INSTALL_DIR" -c advice.detachedHead=false checkout -q FETCH_HEAD
    elif [ -e "$INSTALL_DIR" ] && [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]; then
        die "$INSTALL_DIR exists and isn't a git checkout; pick another --dir."
    else
        say "Fetching $REPO_URL ($REF) into $INSTALL_DIR"
        run mkdir -p "$INSTALL_DIR"
        run git -C "$INSTALL_DIR" init -q
        run git -C "$INSTALL_DIR" remote add origin "$REPO_URL"
        run git -C "$INSTALL_DIR" fetch -q --depth 1 origin "$REF"
        run git -C "$INSTALL_DIR" -c advice.detachedHead=false checkout -q FETCH_HEAD
    fi
    if printf '%s' "$REF" | grep -Eq '^[0-9a-f]{40}$' && [ "$DRY_RUN" = 0 ]; then
        [ "$(git -C "$INSTALL_DIR" rev-parse HEAD)" = "$REF" ] || die "Checked-out commit doesn't match $REF."
        ok "Commit $REF verified"
    fi
}

install_fork() {
    say "Installing Strix from the lockfile"
    # --frozen: exactly the locked versions (litellm included). --no-editable:
    # builds the TUI now, so running Strix later doesn't need Go.
    if [ "$DRY_RUN" = 1 ]; then
        run "(cd $INSTALL_DIR && uv sync --frozen --no-dev --no-editable)"
    else
        (cd "$INSTALL_DIR" && uv sync --frozen --no-dev --no-editable)
    fi
    run mkdir -p "$BIN_DIR"
    if [ "$DRY_RUN" = 1 ]; then
        run "write $BIN_DIR/strix -> $INSTALL_DIR/.venv/bin/strix"
    else
        cat > "$BIN_DIR/strix" <<EOF
#!/bin/sh
# Launcher for the Cat-things Strix fork (installed by scripts/setup.sh).
exec "$INSTALL_DIR/.venv/bin/strix" "\$@"
EOF
        chmod 0755 "$BIN_DIR/strix"
    fi
}

firewall() {
    [ "$WITH_FIREWALL" = 1 ] || return 0
    if [ "$OS" != Linux ]; then
        warn "--firewall is Linux only; on macOS use the sbx kit (sbx/strix) instead."
        return 0
    fi
    need_root
    as_root bash "$INSTALL_DIR/scripts/sandbox-firewall.sh" up
}

# ---------------------------------------------------------------- main

install_packages
install_uv
install_go
has git || die "git is still missing; install it and re-run."
setup_docker
install_sbx
fetch_fork
install_fork
firewall

echo
if [ "$DRY_RUN" = 1 ]; then
    ok "Dry run finished; nothing was changed."
    exit 0
fi
version=$("$BIN_DIR/strix" --version 2>/dev/null || true)
[ -n "$version" ] || die "strix didn't start; see the output above."
ok "$version installed in $INSTALL_DIR"
case ":$ORIGINAL_PATH:" in
    *":$BIN_DIR:"*) ;;
    *) warn "$BIN_DIR isn't on your PATH. Add this to your shell profile:"
       printf '    export PATH="%s:$PATH"\n' "$BIN_DIR" ;;
esac
cat <<EOF

Next:
  export STRIX_LLM="openrouter/z-ai/glm-5.3"   # any LiteLLM model id
  export LLM_API_KEY="..."                      # or the provider's own variable
  strix -n -t ./your-app --scan-mode quick --max-budget 5

Only scan what you own or have permission to test. Hardening notes: $INSTALL_DIR/HARDENING.md
EOF
