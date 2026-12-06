"""Whether the sandbox may reach this machine through ``host.docker.internal``.

Upstream Strix always maps ``host.docker.internal`` to the Docker host gateway
so the agent can test apps served on the user's machine. That also hands any
agent (including one steered by prompt injection) a named route to every
service listening on the host. This fork adds the route only when it is
needed: when a target was rewritten from ``localhost`` to the host gateway, or
when the user forces it with ``STRIX_SANDBOX_HOST_ACCESS=on``.
"""

from __future__ import annotations

from strix.config import security_settings


_requested: dict[str, bool] = {"value": False}


def request_host_access() -> None:
    """Record that a scan target lives on this machine (set during scan setup)."""
    _requested["value"] = True


def reset_host_access_request() -> None:
    _requested["value"] = False


def host_access_enabled() -> bool:
    mode = security_settings().sandbox_host_access
    if mode == "on":
        return True
    if mode == "off":
        return False
    return _requested["value"]
