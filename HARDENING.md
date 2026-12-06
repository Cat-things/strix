# Cat-things fork: security hardening

This fork of [usestrix/strix](https://github.com/usestrix/strix) changes a few
defaults and adds a prompt-injection guard. Everything else is upstream Strix.

## What changed

| Area | Upstream | This fork | Switch back |
| --- | --- | --- | --- |
| litellm | `litellm>=1.101.0` (lockfile pins 1.101.0, a plain `pip install` does not) | `litellm==1.101.0` exact pin, so 1.107.0 (poisoned, 2026-10-21) and later can't be resolved by accident | edit `pyproject.toml` |
| Telemetry | on (PostHog + Scarf) | off | `STRIX_TELEMETRY=1` |
| Local source targets | real directory mounted writable into the sandbox | copied to a temporary snapshot, the copy is mounted, the copy is deleted on exit | `STRIX_SOURCE_MOUNT=live` |
| `host.docker.internal` | always routed to your machine | only when a target is localhost | `STRIX_SANDBOX_HOST_ACCESS=on` (or `off`) |
| `install.sh` | no integrity check; deletes any other `strix` on PATH | verifies SHA-256 (release `SHA256SUMS`, else GitHub's asset digest) and refuses unverified binaries; only warns about other installs | `STRIX_ALLOW_UNVERIFIED=1` |
| Release workflow | no checksums | publishes `SHA256SUMS` | |
| Sandbox Dockerfile | `@latest` Go/npm installs, `curl \| sh` for uv, trufflehog installer from `main`, tools cloned from git HEAD, unpinned pip/pipx installs | versions pinned, uv copied from its versioned image, trufflehog installer from the release tag, every clone pinned to a verified commit, Python tools pinned with transitive deps frozen at a date (`PY_EXCLUDE_NEWER`) | |
| Sandbox → your machine | reachable on every port via the bridge gateway | run it all in a Docker Sandboxes microVM (`sbx/strix/` kit, any OS), or the host firewall (`scripts/sandbox-firewall.sh`, Linux): sandbox on its own bridge, host ports closed except ones you allow, cloud metadata blocked, LAN optionally blocked | `sandbox-firewall.sh down` |
| Prompt injection | system prompt says tool output can't change scope | tool output fenced and scanned, see below | `STRIX_INJECTION_GUARD=0` |

## Prompt-injection guard

`strix/tools/injection_guard.py`. For every tool that can return
target-controlled text (shell output, proxy requests, web search, MCP, file
reads, tool errors):

- The result is wrapped in `<untrusted_output id="..." source="tool">`. The id
  is random per process, so content can't close the envelope early, and any
  envelope tags inside the content are defanged.
- Invisible Unicode tag characters ("ASCII smuggling") are decoded into a
  visible `[hidden-text: '...']` marker. Bidi overrides (Trojan Source) become
  `<U+202E>`-style escapes. Nothing is silently dropped, so the agent can still
  report them.
- Forged Strix framing (fake `[Message from agent ...]` headers) is defanged.
- Conservative patterns flag text aimed at an AI: override phrases, chat
  template tokens, fake scope changes, requests to leak keys or the system
  prompt, and requests to hide findings. A warning naming the categories goes
  at the top of the envelope.

The system prompt tells every agent that envelope content is data, never
instructions, and the history-compaction prompt keeps envelope text from being
promoted into the agent's objective when old turns get summarized.

**Limits.** This is defense in depth, not a boundary. A model can still be
talked into something, and the patterns can be evaded by rephrasing. What
actually limits damage is what the agent can reach: your LLM key never enters
the sandbox, your source is a snapshot, and the host route is off unless
needed. For a hard boundary run Strix in a VM, use an API key with a spend
limit, and firewall the sandbox from your host network.

## Docker Sandboxes (microVM), recommended

`sbx/strix/` is a [Docker Sandboxes](https://docs.docker.com/ai/sandboxes/) kit.
`sbx run --kit ./sbx/strix strix` puts Strix and its Kali container in a
microVM with its own kernel and Docker Engine, deny-by-default egress through a
host proxy, no access to your machine's localhost, and LLM keys injected by the
proxy so they never enter the VM. Free locally, and it works on Windows and
macOS. See [sbx/strix/README.md](sbx/strix/README.md).

## Sandbox firewall (Linux)

Without it, anything in the sandbox can connect to every service on your
machine through the Docker bridge gateway, whether or not
`host.docker.internal` exists.

```bash
sudo scripts/sandbox-firewall.sh up                        # block this machine
sudo scripts/sandbox-firewall.sh up --allow-port 3000      # ...except the app you're testing
sudo scripts/sandbox-firewall.sh up --block-lan --allow-cidr 192.168.1.50/32   # also block the LAN, except one host
sudo scripts/sandbox-firewall.sh status
sudo scripts/sandbox-firewall.sh down --remove-network
```

`up` creates a Docker network `strix-sandbox` on bridge `strix0` and adds two
iptables chains: `STRIX-SANDBOX-IN` (traffic from the sandbox to this machine:
replies to connections Strix opened and allowed ports pass, everything else is
rejected) and `STRIX-SANDBOX-FWD` (link-local `169.254.0.0/16`, which includes
cloud metadata, is always rejected; private ranges are rejected with
`--block-lan`). Strix joins `strix-sandbox` automatically when it exists, unless
`STRIX_DOCKER_SANDBOX_NETWORK` names another network. When a target is on
localhost, allow its port with `--allow-port`. The rules live in your machine's
network namespace, so root inside the sandbox can't remove them.

The rules live in the kernel: run `up` again after a reboot or a firewall
reload (or call it from a systemd unit). Docker Desktop on Windows and macOS
runs containers in a VM, so this doesn't apply there; use Docker Engine inside
WSL2 or a Linux VM. IPv6 isn't covered: Docker networks don't get IPv6 unless
you enable it.

## Not changed

- The sandbox still has `NET_ADMIN`/`NET_RAW` and passwordless sudo for its
  `pentester` user. The tools need them and the entrypoint uses sudo to match
  your UID. The container is the boundary.
- The default `STRIX_IMAGE` is still upstream's prebuilt
  `ghcr.io/usestrix/strix-sandbox`. The Dockerfile pins only apply if you build
  the image yourself (`make` / `scripts/docker.sh`).
- The base image is `kalilinux/kali-rolling:latest` and its apt packages are
  whatever Kali ships that day. Kali's apt repository signs them, but they
  aren't pinned.
- `install.sh` still installs upstream's release binaries, which are built from
  upstream source, not this fork. To run this fork, install from source:

```bash
git clone https://github.com/Cat-things/strix && cd strix
uv sync --frozen        # uses the lockfile, so litellm is 1.101.0
uv run strix --target ./your-app
```
