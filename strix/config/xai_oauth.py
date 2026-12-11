"""xAI Grok subscription auth (SuperGrok / X Premium+): device-code login, token
refresh, and the OpenAI-compatible client that routes inference to ``api.x.ai``.

Uses the same public OAuth client that xAI's own Grok CLI and partner agents use:
an RFC 8628 device-code login against ``auth.x.ai``, then the access token as a
``Bearer`` token on xAI's OpenAI-compatible API. Select it with
``STRIX_LLM=grok-sub/<model>`` after ``strix auth login grok``.

xAI gates OAuth API access by subscription tier: some accounts with an active
subscription still get HTTP 403. Those accounts need an ``XAI_API_KEY`` and an
``xai/<model>`` STRIX_LLM instead.
"""

from __future__ import annotations

import base64
import contextlib
import json
import logging
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import requests

from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from openai import AsyncOpenAI


logger = logging.getLogger(__name__)


PROVIDER = "xai"

ISSUER = "https://auth.x.ai"
DISCOVERY_URL = f"{ISSUER}/.well-known/openid-configuration"
DEVICE_CODE_URL = f"{ISSUER}/oauth2/device/code"
CLIENT_ID = "b1a00492-073a-47ea-816f-4c329264a828"
SCOPE = "openid profile email offline_access grok-cli:access api:access"
DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
BASE_URL = "https://api.x.ai/v1"

SUBSCRIPTION_PREFIX = "grok-sub/"

_HTTP_TIMEOUT = 30
# Device-code logins can return ~15-minute tokens, so refresh shortly before
# expiry rather than an hour early (which would refresh on every request).
_EXPIRY_SKEW_S = 120
_DEFAULT_TTL_S = 900
_SLOW_DOWN_STEP_S = 5

_refresh_lock = threading.Lock()

# Kept apart from ChatGPT's subscription-auth.json so the two logins never
# overwrite each other and upstream changes to that file can't affect this one.
AUTH_PATH = Path.home() / ".strix" / "xai-auth.json"

_TIER_DENIED_HINT = (
    "xAI refused API access for this account (HTTP 403). xAI limits OAuth API use to "
    "some subscription tiers even when the subscription is active, and signing in again "
    "won't change that. Use an API key instead: set XAI_API_KEY and "
    "STRIX_LLM=xai/<model>."
)


class XaiAuthError(Exception):
    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        super().__init__(message or code)


# --- model selection -------------------------------------------------------


def subscription_model(model_name: str | None) -> str | None:
    """The model slug behind a ``grok-sub/<model>`` STRIX_LLM, or None."""
    name = (model_name or "").strip()
    if not name.lower().startswith(SUBSCRIPTION_PREFIX):
        return None
    return name[len(SUBSCRIPTION_PREFIX) :] or None


# --- origin pinning --------------------------------------------------------


def is_xai_origin(url: Any) -> bool:
    """True for an HTTPS URL on ``x.ai`` or a ``*.x.ai`` subdomain.

    Anything ambiguous (userinfo, backslashes, a bad port) is refused: HTTP
    clients disagree on where such an authority ends, so the bearer or refresh
    token could reach another host.
    """
    if not isinstance(url, str) or "\\" in url:
        return False
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        _ = parsed.port  # raises on a non-numeric or out-of-range port
    except ValueError:
        return False
    if parsed.scheme != "https" or "@" in parsed.netloc or not host:
        return False
    return host == "x.ai" or host.endswith(".x.ai")


def _require_xai_origin(url: Any, what: str) -> str:
    if not is_xai_origin(url):
        raise XaiAuthError(
            "discovery_invalid",
            f"xAI {what} is not an HTTPS URL on x.ai; refusing to send credentials there.",
        )
    return str(url)


# --- HTTP helpers (patched in tests) ---------------------------------------


def _get_json(url: str) -> dict[str, Any]:
    try:
        response = requests.get(url, headers={"Accept": "application/json"}, timeout=_HTTP_TIMEOUT)
    except requests.RequestException as exc:
        raise XaiAuthError("unavailable", f"could not reach {url}: {exc}") from exc
    if response.status_code != 200:
        raise XaiAuthError("discovery_failed", f"{url} returned HTTP {response.status_code}")
    try:
        data = response.json()
    except ValueError as exc:
        raise XaiAuthError("discovery_failed", f"{url} returned invalid JSON") from exc
    if not isinstance(data, dict):
        raise XaiAuthError("discovery_failed", f"{url} returned a non-object")
    return data


def _post_form(url: str, payload: dict[str, str]) -> tuple[int, dict[str, Any]]:
    """POST a form and return ``(status, json_body)``; a non-JSON body becomes ``{}``."""
    try:
        response = requests.post(
            url, data=payload, headers={"Accept": "application/json"}, timeout=_HTTP_TIMEOUT
        )
    except requests.RequestException as exc:
        raise XaiAuthError("unavailable", f"could not reach {url}: {exc}") from exc
    try:
        data = response.json()
    except ValueError:
        data = {}
    return response.status_code, data if isinstance(data, dict) else {}


# --- discovery and device-code login ---------------------------------------


def discover_token_endpoint() -> str:
    endpoint = _get_json(DISCOVERY_URL).get("token_endpoint")
    return _require_xai_origin(endpoint, "token endpoint")


def request_device_code() -> dict[str, Any]:
    status, data = _post_form(DEVICE_CODE_URL, {"client_id": CLIENT_ID, "scope": SCOPE})
    if status != 200:
        raise XaiAuthError(
            "device_code_failed", f"xAI device-code request failed (HTTP {status}): {data}"
        )
    required = ("device_code", "user_code", "verification_uri", "expires_in", "interval")
    missing = [key for key in required if key not in data]
    if missing:
        raise XaiAuthError(
            "device_code_invalid", f"xAI device-code response is missing: {', '.join(missing)}"
        )
    return data


def poll_device_token(
    token_endpoint: str,
    device: dict[str, Any],
    *,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Poll until the user approves the device code; return a token record."""
    token_endpoint = _require_xai_origin(token_endpoint, "token endpoint")
    interval = max(1, int(device.get("interval") or 5))
    deadline = time.monotonic() + max(1, int(device.get("expires_in") or 600))
    payload = {
        "grant_type": DEVICE_CODE_GRANT,
        "client_id": CLIENT_ID,
        "device_code": str(device["device_code"]),
    }
    while True:
        sleep(interval)
        if time.monotonic() > deadline:
            raise XaiAuthError("device_code_timeout", "timed out waiting for approval on x.ai")
        status, data = _post_form(token_endpoint, payload)
        if status == 200:
            return _record_from_token_response(data, token_endpoint)
        error = str(data.get("error") or "")
        if error == "authorization_pending":
            continue
        if error == "slow_down":
            interval += _SLOW_DOWN_STEP_S
            continue
        if error in {"access_denied", "expired_token"}:
            raise XaiAuthError(error, f"xAI sign-in did not complete: {error}")
        if status == 403:
            raise XaiAuthError("tier_denied", _TIER_DENIED_HINT)
        detail = data.get("error_description") or error or f"HTTP {status}"
        raise XaiAuthError("device_token_failed", f"xAI sign-in failed: {detail}")


# --- token records ---------------------------------------------------------


def _jwt_exp(token: str) -> float | None:
    """The ``exp`` claim of a JWT, unverified (xAI checks it on use)."""
    if not isinstance(token, str) or token.count(".") != 2:
        return None
    segment = token.split(".")[1]
    try:
        payload = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
    except (ValueError, json.JSONDecodeError):
        return None
    exp = payload.get("exp") if isinstance(payload, dict) else None
    return float(exp) if isinstance(exp, int | float) else None


def _record_from_token_response(
    data: dict[str, Any], token_endpoint: str, refresh_fallback: str | None = None
) -> dict[str, Any]:
    access = data.get("access_token")
    # xAI rotates the refresh token on every refresh; keep the old one if a
    # response ever omits it.
    refresh = data.get("refresh_token") or refresh_fallback
    if not isinstance(access, str) or not access:
        raise XaiAuthError("bad_response", "xAI token response is missing access_token")
    if not isinstance(refresh, str) or not refresh:
        raise XaiAuthError("bad_response", "xAI token response is missing refresh_token")
    expires_in = data.get("expires_in")
    if isinstance(expires_in, int | float) and expires_in > 0:
        expires_at = time.time() + float(expires_in)
    else:
        expires_at = _jwt_exp(access) or time.time() + _DEFAULT_TTL_S
    return {
        "type": "oauth",
        "provider": PROVIDER,
        "access": access,
        "refresh": refresh,
        "expires_at": expires_at,
        "token_endpoint": token_endpoint,
    }


def _read_store() -> dict[str, Any]:
    try:
        data = json.loads(AUTH_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def read_record() -> dict[str, Any] | None:
    record = _read_store().get(PROVIDER)
    if not isinstance(record, dict) or record.get("type") != "oauth":
        return None
    if not (record.get("access") and record.get("refresh")):
        return None
    return record


def is_authenticated() -> bool:
    return read_record() is not None


def save_record(record: dict[str, Any]) -> None:
    data = _read_store()
    data[PROVIDER] = record
    write_secret_text(AUTH_PATH, json.dumps(data, indent=2))


def logout() -> None:
    data = _read_store()
    data.pop(PROVIDER, None)
    if data:
        write_secret_text(AUTH_PATH, json.dumps(data, indent=2))
        return
    with contextlib.suppress(OSError):
        AUTH_PATH.unlink()


# --- refresh ---------------------------------------------------------------


def refresh_tokens(refresh_token: str, token_endpoint: str) -> dict[str, Any]:
    token_endpoint = _require_xai_origin(token_endpoint, "token endpoint")
    status, data = _post_form(
        token_endpoint,
        {"grant_type": "refresh_token", "client_id": CLIENT_ID, "refresh_token": refresh_token},
    )
    if status == 403:
        raise XaiAuthError("tier_denied", _TIER_DENIED_HINT)
    if status != 200:
        detail = data.get("error_description") or data.get("error") or f"HTTP {status}"
        raise XaiAuthError(
            "refresh_failed",
            f"xAI token refresh failed: {detail}. Sign in again with: strix auth login grok",
        )
    return _record_from_token_response(data, token_endpoint, refresh_fallback=refresh_token)


def _near_expiry(record: dict[str, Any]) -> bool:
    expires_at = record.get("expires_at")
    if not isinstance(expires_at, int | float):
        return True
    return expires_at - _EXPIRY_SKEW_S <= time.time()


@contextlib.contextmanager
def _refresh_guard() -> Iterator[None]:
    """Serialize refresh within (lock) and across (flock) Strix processes, so two
    runs can't both spend the single-use refresh token."""
    with _refresh_lock:
        try:
            import fcntl  # noqa: PLC0415

            lock_path = AUTH_PATH.with_suffix(".lock")
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            handle = lock_path.open("w")
        except (ImportError, OSError):
            yield
            return
        try:
            with contextlib.suppress(OSError):
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            handle.close()


_NOT_SIGNED_IN = "not signed in to Grok; run: strix auth login grok"


def get_valid_token() -> str:
    """Return a usable access token, refreshing under the cross-process guard."""
    record = read_record()
    if record is None:
        raise XaiAuthError("not_authenticated", _NOT_SIGNED_IN)
    if not _near_expiry(record):
        return str(record["access"])
    with _refresh_guard():
        record = read_record()
        if record is None:
            raise XaiAuthError("not_authenticated", _NOT_SIGNED_IN)
        if not _near_expiry(record):
            return str(record["access"])
        endpoint = record.get("token_endpoint") or discover_token_endpoint()
        try:
            refreshed = refresh_tokens(str(record["refresh"]), endpoint)
        except XaiAuthError as exc:
            # A peer process may have spent this refresh token already.
            latest = read_record()
            if latest and latest["refresh"] != record["refresh"] and not _near_expiry(latest):
                return str(latest["access"])
            if exc.code == "tier_denied":
                logout()  # dead grant: fail fast on the next run instead of retrying
            raise
        save_record(refreshed)
        return str(refreshed["access"])


# --- inference client ------------------------------------------------------


def build_openai_client() -> AsyncOpenAI:
    """An ``AsyncOpenAI`` for xAI's API. A per-request hook stamps a fresh bearer
    token, so long scans survive expiry, and refuses any non-xAI destination."""
    import asyncio  # noqa: PLC0415

    import httpx  # noqa: PLC0415
    from openai import AsyncOpenAI  # noqa: PLC0415

    from strix.llm import request_log  # noqa: PLC0415

    get_valid_token()  # fail fast at configure time if the sign-in is dead

    async def _auth_hook(request: httpx.Request) -> None:
        if not is_xai_origin(str(request.url)):
            raise XaiAuthError(
                "discovery_invalid", "refusing to send the Grok subscription token off x.ai"
            )
        access = await asyncio.to_thread(get_valid_token)
        request.headers["Authorization"] = f"Bearer {access}"

    http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(600.0, connect=30.0),
        event_hooks={"request": [_auth_hook]},
    )
    request_log.observe_http_client(http_client)
    return AsyncOpenAI(
        api_key="strix-xai-oauth",  # placeholder; the hook overwrites Authorization
        base_url=BASE_URL,
        http_client=http_client,
    )


_subscription_client: AsyncOpenAI | None = None


def get_subscription_client() -> AsyncOpenAI:
    global _subscription_client  # noqa: PLW0603
    if _subscription_client is None:
        _subscription_client = build_openai_client()
    return _subscription_client
