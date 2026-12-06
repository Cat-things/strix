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
| Sandbox Dockerfile | `@latest` Go/npm installs, `curl \| sh` for uv, trufflehog installer from `main` | versions pinned, uv copied from its versioned image, trufflehog installer from the release tag | |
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

## Not changed

- The sandbox still has `NET_ADMIN`/`NET_RAW` and passwordless sudo for its
  `pentester` user. The tools need them and the entrypoint uses sudo to match
  your UID. The container is the boundary.
- Without `host.docker.internal` the host is still reachable from Docker's
  default bridge by its gateway IP. Firewall it if that matters to you.
- The default `STRIX_IMAGE` is still upstream's prebuilt
  `ghcr.io/usestrix/strix-sandbox`. The Dockerfile pins only apply if you build
  the image yourself (`make` / `scripts/docker.sh`).
- Some sandbox tools are still cloned from git HEAD or `pip install`ed without
  pins (JS-Snooper, jsniper, jwt_tool, tree-sitter parsers, the `/app/.venv`
  packages).
- `install.sh` still installs upstream's release binaries, which are built from
  upstream source, not this fork. To run this fork, install from source:

```bash
git clone https://github.com/Cat-things/strix && cd strix
uv sync --frozen        # uses the lockfile, so litellm is 1.101.0
uv run strix --target ./your-app
```
