# Strix in a Docker Sandbox (microVM)

This kit runs Strix inside [Docker Sandboxes](https://docs.docker.com/ai/sandboxes/)
(`sbx`): a microVM with its own kernel and its own private Docker Engine. Strix
and its Kali sandbox container both live inside the VM, so:

- nothing in the scan shares your kernel or your Docker daemon
- outbound traffic goes through a host proxy that denies everything you
  haven't allowed, and your machine's localhost is unreachable
- your LLM key stays on the host: the proxy injects it into requests, the VM
  only sees a placeholder
- it works on Windows and macOS, unlike `scripts/sandbox-firewall.sh`

Running sandboxes locally is free; you pay your LLM provider as usual.

## Run it

```bash
# 1. install sbx (Windows: winget, macOS: brew, Ubuntu: Docker's apt repo, docker-sbx)
winget install Docker.sbx

# 2. store your LLM key on the host (openrouter, anthropic, openai or google)
sbx secret set openrouter

# 3. allow each target you will scan, and nothing else
sbx policy allow network staging.example.com

# 4. start the sandbox from the project you want to test (it becomes the workspace)
cd path/to/your-project
sbx run --kit "git+https://github.com/Cat-things/strix.git#ref=main&dir=sbx/strix" strix
```

`sbx` only installs kits from Docker Hub by default. Allow this repository once:

```bash
sbx settings set kit.allowedSources '["docker.io/","github.com/Cat-things/"]'
```

or use a local checkout: `sbx run --kit ./sbx/strix strix`.

Inside the sandbox shell:

```bash
export STRIX_LLM="openrouter/z-ai/glm-5.3"   # any LiteLLM model id for a provider you bound
strix -n -t . --scan-mode quick --max-budget 5
```

Leave `LLM_API_KEY` unset: LiteLLM reads `OPENROUTER_API_KEY` (or the matching
provider variable), which holds the proxy placeholder.

## Pin the version

The kit installs `main` of this fork by default. Pin a commit, which is
fetched and verified:

```bash
sbx run --kit ./sbx/strix --kit-arg strix.strixRef=<40-char sha> strix
```

`--kit-arg strix.strixRepo=https://github.com/<you>/<repo>.git` installs another fork.
Dependencies come from `uv.lock` (`uv sync --frozen`), so litellm stays at the
pinned version.

## What the policy allows

The kit allows only: the four LLM APIs, `github.com`, `pypi.org`,
`files.pythonhosted.org`, `proxy.golang.org` and `sum.golang.org` (installing
Strix and building its TUI), and `ghcr.io` plus
`pkg-containers.githubusercontent.com` (pulling Strix's sandbox image).
Targets are yours to allow. `sbx policy log` shows what got blocked.

## Limits

- Outbound UDP is blocked unless you enable sbx's experimental UDP egress, and
  ICMP is always blocked. Ping sweeps and UDP scans won't work. TCP goes through
  the proxy, so raw-socket scans such as `nmap -sS` probably won't either (not
  tested); web and API testing works over normal TCP connections.
- Apps on your own machine (`localhost`) are unreachable from the sandbox. Run
  the app you're testing inside the sandbox too (it has Docker), or deploy it
  somewhere you can allow.
- The workspace is your real project directory, mounted read-write. Strix's
  default snapshot mode (`STRIX_SOURCE_MOUNT=snapshot`) still makes the agents
  work on a copy.
- The first scan pulls Strix's sandbox image (several GB) into the VM.
