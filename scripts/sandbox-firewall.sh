#!/usr/bin/env bash
# Keep the Strix sandbox from reaching this machine (and optionally your LAN).
#
# Docker containers can open connections to every service listening on the
# host: the bridge gateway IP is the host. Strix's agents run arbitrary
# commands in the sandbox, and a target can try to steer them with prompt
# injection, so this script puts the sandbox on its own bridge and adds host
# firewall rules for it:
#
#   * sandbox -> this machine: rejected, except ports you allow
#   * sandbox -> link-local / cloud metadata (169.254.0.0/16): rejected
#   * sandbox -> private LAN ranges: rejected with --block-lan, except CIDRs
#     you allow
#   * everything else (the internet, your targets): unchanged
#
# Strix joins the "strix-sandbox" network automatically when it exists (Linux
# only). Rules live in the kernel, so run `up` again after a reboot or a
# firewall reload.
#
# Linux with Docker Engine only. Docker Desktop (Windows/macOS) runs containers
# in a VM where these rules can't apply.

set -euo pipefail

NETWORK="strix-sandbox"
BRIDGE="strix0"
LABEL="strix.sandbox.firewall"
CHAIN_IN="STRIX-SANDBOX-IN"
CHAIN_FWD="STRIX-SANDBOX-FWD"
LAN_RANGES=(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10)

DRY_RUN=0
BLOCK_LAN=0
REMOVE_NETWORK=0
ALLOW_PORTS=()
ALLOW_CIDRS=()

usage() {
    cat <<EOF
Usage:
  sudo $0 up [--allow-port PORT[/tcp|/udp]]... [--block-lan] [--allow-cidr CIDR]... [--dry-run]
  sudo $0 down [--remove-network] [--dry-run]
  sudo $0 status

up        Create the "$NETWORK" Docker network (bridge $BRIDGE) and (re)apply the rules.
          --allow-port  let the sandbox reach this port on this machine, e.g. the
                        local app you are testing (repeatable; default tcp)
          --block-lan   also reject private ranges (${LAN_RANGES[*]})
          --allow-cidr  exempt a range from --block-lan, e.g. 192.168.1.50/32
down      Remove the rules (and the network with --remove-network).
status    Show the network and the current rules.
--dry-run print the changes instead of making them.
EOF
}

die() { echo "sandbox-firewall: $*" >&2; exit 1; }

# Mutating commands go through run so --dry-run can print them.
run() {
    if [[ $DRY_RUN == 1 ]]; then
        printf '+ %s\n' "$*"
    else
        "$@"
    fi
}

run_quiet() {
    if [[ $DRY_RUN == 1 ]]; then
        run "$@"
    else
        "$@" >/dev/null
    fi
}

valid_port() {
    [[ $1 =~ ^([0-9]{1,5})(/(tcp|udp))?$ ]] || return 1
    local port=$((10#${BASH_REMATCH[1]}))
    (( port >= 1 && port <= 65535 ))
}

valid_cidr() {
    [[ $1 =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$ ]] || return 1
    local i
    for i in 1 2 3 4; do (( 10#${BASH_REMATCH[i]} <= 255 )) || return 1; done
    (( 10#${BASH_REMATCH[5]} <= 32 ))
}

preflight() {
    [[ $(uname -s) == Linux ]] || die "Linux only (Docker Desktop runs containers in a VM)."
    command -v docker >/dev/null 2>&1 || die "docker not found."
    command -v iptables >/dev/null 2>&1 || die "iptables not found."
    if [[ $DRY_RUN == 0 && $EUID -ne 0 ]]; then
        die "needs root for iptables: run it with sudo."
    fi
}

network_exists() { docker network inspect "$NETWORK" >/dev/null 2>&1; }

ensure_network() {
    if network_exists; then
        local bridge label
        bridge=$(docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' "$NETWORK")
        label=$(docker network inspect -f "{{index .Labels \"$LABEL\"}}" "$NETWORK")
        [[ $bridge == "$BRIDGE" ]] || die "network $NETWORK exists but its bridge is '$bridge', not $BRIDGE. Remove it first."
        [[ $label == 1 ]] || die "network $NETWORK exists but was not created by this script. Remove it first."
        return
    fi
    run_quiet docker network create --driver bridge \
        --label "$LABEL=1" \
        -o "com.docker.network.bridge.name=$BRIDGE" \
        -o com.docker.network.bridge.enable_icc=false \
        "$NETWORK"
}

fresh_chain() {
    run iptables -w -N "$1" 2>/dev/null || true
    run iptables -w -F "$1"
}

hook() {  # hook PARENT CHAIN: jump from PARENT to CHAIN for traffic from the bridge
    if [[ $DRY_RUN == 0 ]] && iptables -w -C "$1" -i "$BRIDGE" -j "$2" 2>/dev/null; then
        return
    fi
    run iptables -w -I "$1" 1 -i "$BRIDGE" -j "$2"
}

unhook() {
    while iptables -w -C "$1" -i "$BRIDGE" -j "$2" 2>/dev/null; do
        run iptables -w -D "$1" -i "$BRIDGE" -j "$2"
        if [[ $DRY_RUN == 1 ]]; then break; fi
    done
    return 0
}

forward_parent() {
    # Docker evaluates DOCKER-USER before its own forwarding rules; fall back
    # to FORWARD when Docker isn't managing iptables.
    if iptables -w -S DOCKER-USER >/dev/null 2>&1; then echo DOCKER-USER; else echo FORWARD; fi
}

cmd_up() {
    preflight
    ensure_network

    # sandbox -> this machine
    fresh_chain "$CHAIN_IN"
    run iptables -w -A "$CHAIN_IN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    local spec port proto
    for spec in "${ALLOW_PORTS[@]}"; do
        port=${spec%%/*}
        proto=tcp
        [[ $spec == */* ]] && proto=${spec##*/}
        run iptables -w -A "$CHAIN_IN" -p "$proto" --dport "$port" -j ACCEPT
    done
    run iptables -w -A "$CHAIN_IN" -p tcp -j REJECT --reject-with tcp-reset
    run iptables -w -A "$CHAIN_IN" -j REJECT --reject-with icmp-port-unreachable
    hook INPUT "$CHAIN_IN"

    # sandbox -> other networks (forwarded traffic)
    local parent cidr
    parent=$(forward_parent)
    fresh_chain "$CHAIN_FWD"
    run iptables -w -A "$CHAIN_FWD" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    for cidr in "${ALLOW_CIDRS[@]}"; do
        run iptables -w -A "$CHAIN_FWD" -d "$cidr" -j RETURN
    done
    run iptables -w -A "$CHAIN_FWD" -d 169.254.0.0/16 -j REJECT --reject-with icmp-net-unreachable
    if [[ $BLOCK_LAN == 1 ]]; then
        for cidr in "${LAN_RANGES[@]}"; do
            run iptables -w -A "$CHAIN_FWD" -d "$cidr" -j REJECT --reject-with icmp-net-unreachable
        done
    fi
    run iptables -w -A "$CHAIN_FWD" -j RETURN
    hook "$parent" "$CHAIN_FWD"

    if [[ $DRY_RUN == 0 ]]; then
        echo "✓ Sandbox firewall up on $NETWORK ($BRIDGE)."
        if ((${#ALLOW_PORTS[@]})); then
            echo "  Host ports the sandbox may reach: ${ALLOW_PORTS[*]}"
        else
            echo "  The sandbox can't reach any port on this machine."
        fi
        if [[ $BLOCK_LAN == 1 ]]; then
            echo "  Private LAN ranges blocked${ALLOW_CIDRS:+ except ${ALLOW_CIDRS[*]}}."
        fi
        echo "  Strix uses this network automatically. Run 'up' again after a reboot or firewall reload."
    fi
}

cmd_down() {
    preflight
    local parent
    for parent in DOCKER-USER FORWARD; do unhook "$parent" "$CHAIN_FWD"; done
    unhook INPUT "$CHAIN_IN"
    local chain
    for chain in "$CHAIN_IN" "$CHAIN_FWD"; do
        if [[ $DRY_RUN == 1 ]] || iptables -w -S "$chain" >/dev/null 2>&1; then
            run iptables -w -F "$chain"
            run iptables -w -X "$chain"
        fi
    done
    if [[ $REMOVE_NETWORK == 1 ]] && { [[ $DRY_RUN == 1 ]] || network_exists; }; then
        run_quiet docker network rm "$NETWORK"
    fi
    if [[ $DRY_RUN == 0 ]]; then echo "✓ Sandbox firewall removed."; fi
}

cmd_status() {
    if network_exists; then
        echo "Network: $NETWORK (bridge $(docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' "$NETWORK"))"
    else
        echo "Network: $NETWORK does not exist (run 'up')."
    fi
    if [[ $EUID -ne 0 ]]; then
        echo "Rules: run with sudo to show them."
        return
    fi
    local chain
    for chain in "$CHAIN_IN" "$CHAIN_FWD"; do
        if iptables -w -S "$chain" >/dev/null 2>&1; then
            iptables -w -S "$chain"
        else
            echo "Chain $chain: missing (firewall is down)."
        fi
    done
}

main() {
    local command=${1:-}
    [[ -n $command ]] || { usage; exit 1; }
    shift
    while (($#)); do
        case $1 in
            --allow-port)
                [[ $# -ge 2 ]] && valid_port "$2" || die "--allow-port needs PORT or PORT/tcp|udp"
                ALLOW_PORTS+=("$2"); shift 2 ;;
            --allow-cidr)
                [[ $# -ge 2 ]] && valid_cidr "$2" || die "--allow-cidr needs an IPv4 CIDR like 192.168.1.0/24"
                ALLOW_CIDRS+=("$2"); shift 2 ;;
            --block-lan) BLOCK_LAN=1; shift ;;
            --remove-network) REMOVE_NETWORK=1; shift ;;
            --dry-run) DRY_RUN=1; shift ;;
            -h|--help) usage; exit 0 ;;
            *) die "unknown option: $1 (see --help)" ;;
        esac
    done
    case $command in
        up) cmd_up ;;
        down) cmd_down ;;
        status) cmd_status ;;
        -h|--help|help) usage ;;
        *) usage; exit 1 ;;
    esac
}

main "$@"
