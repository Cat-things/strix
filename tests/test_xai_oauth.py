"""Tests for xAI Grok subscription auth (SuperGrok / X Premium+ OAuth)."""

from __future__ import annotations

import asyncio
import base64
import json
import time
from typing import TYPE_CHECKING, Any

import httpx
import pytest

from strix.config import codex, xai_oauth


if TYPE_CHECKING:
    from pathlib import Path


TOKEN_ENDPOINT = "https://auth.x.ai/oauth2/token"  # noqa: S105


def _jwt(exp: float) -> str:
    def seg(obj: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{seg({'alg': 'none'})}.{seg({'exp': exp})}.sig"


def _record(access: str, refresh: str, expires_at: float) -> dict[str, Any]:
    return {
        "type": "oauth",
        "provider": "xai",
        "access": access,
        "refresh": refresh,
        "expires_at": expires_at,
        "token_endpoint": TOKEN_ENDPOINT,
    }


@pytest.fixture(autouse=True)
def _tmp_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "home" / ".strix" / "xai-auth.json"
    monkeypatch.setattr(xai_oauth, "AUTH_PATH", path)
    monkeypatch.setattr(xai_oauth, "_subscription_client", None)
    return path


# --- model selection -------------------------------------------------------


@pytest.mark.parametrize(
    ("model", "expected"),
    [
        ("grok-sub/grok-4", "grok-4"),
        ("GROK-SUB/grok-code-fast-1", "grok-code-fast-1"),
        ("  grok-sub/grok-4  ", "grok-4"),
        ("grok-sub/", None),
        ("xai/grok-4", None),
        ("chatgpt/gpt-5.4", None),
        (None, None),
        ("", None),
    ],
)
def test_subscription_model(model: str | None, expected: str | None) -> None:
    assert xai_oauth.subscription_model(model) == expected


def test_auth_mode_counts_grok_subscription() -> None:
    assert codex.auth_mode("grok-sub/grok-4") == "subscription"
    assert codex.auth_mode("chatgpt/gpt-5.4") == "subscription"
    assert codex.auth_mode("xai/grok-4") == "api_key"


# --- origin pinning --------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://auth.x.ai/oauth2/token", True),
        ("https://x.ai/token", True),
        ("http://auth.x.ai/oauth2/token", False),
        ("https://auth.x.ai.evil.com/token", False),
        ("https://evilx.ai/token", False),
        ("https://user:pw@auth.x.ai/token", False),
        ("https://evil.com\\@auth.x.ai/token", False),
        ("https://auth.x.ai:notaport/token", False),
        ("not a url", False),
        (None, False),
    ],
)
def test_is_xai_origin(url: Any, ok: bool) -> None:
    assert xai_oauth.is_xai_origin(url) is ok


def test_discover_rejects_off_origin_token_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        xai_oauth,
        "_get_json",
        lambda _url: {"token_endpoint": "https://attacker.example/token"},
    )
    with pytest.raises(xai_oauth.XaiAuthError) as excinfo:
        xai_oauth.discover_token_endpoint()
    assert excinfo.value.code == "discovery_invalid"


def test_discover_returns_validated_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(xai_oauth, "_get_json", lambda _url: {"token_endpoint": TOKEN_ENDPOINT})
    assert xai_oauth.discover_token_endpoint() == TOKEN_ENDPOINT


# --- device-code login -----------------------------------------------------


def test_request_device_code_sends_client_and_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def _fake_post(url: str, payload: dict[str, str]) -> tuple[int, dict[str, Any]]:
        seen["url"], seen["payload"] = url, payload
        return 200, {
            "device_code": "dev",
            "user_code": "ABCD-EFGH",
            "verification_uri": "https://accounts.x.ai/device",
            "verification_uri_complete": "https://accounts.x.ai/device?code=ABCD-EFGH",
            "expires_in": 600,
            "interval": 5,
        }

    monkeypatch.setattr(xai_oauth, "_post_form", _fake_post)
    device = xai_oauth.request_device_code()
    assert seen["url"] == xai_oauth.DEVICE_CODE_URL
    assert seen["payload"] == {"client_id": xai_oauth.CLIENT_ID, "scope": xai_oauth.SCOPE}
    assert device["user_code"] == "ABCD-EFGH"


def test_request_device_code_rejects_incomplete_response(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(xai_oauth, "_post_form", lambda _u, _p: (200, {"device_code": "dev"}))
    with pytest.raises(xai_oauth.XaiAuthError) as excinfo:
        xai_oauth.request_device_code()
    assert excinfo.value.code == "device_code_invalid"


def test_poll_waits_through_pending_and_slow_down(monkeypatch: pytest.MonkeyPatch) -> None:
    replies = [
        (400, {"error": "authorization_pending"}),
        (400, {"error": "slow_down"}),
        (200, {"access_token": _jwt(time.time() + 900), "refresh_token": "r1", "expires_in": 900}),
    ]
    sleeps: list[float] = []

    def _fake_post(url: str, payload: dict[str, str]) -> tuple[int, dict[str, Any]]:
        assert url == TOKEN_ENDPOINT
        assert payload["grant_type"] == "urn:ietf:params:oauth:grant-type:device_code"
        assert payload["device_code"] == "dev"
        return replies.pop(0)

    monkeypatch.setattr(xai_oauth, "_post_form", _fake_post)
    record = xai_oauth.poll_device_token(
        TOKEN_ENDPOINT,
        {"device_code": "dev", "interval": 2, "expires_in": 600},
        sleep=sleeps.append,
    )
    assert record["refresh"] == "r1"
    assert record["token_endpoint"] == TOKEN_ENDPOINT
    # slow_down adds 5 seconds to the polling interval (RFC 8628).
    assert sleeps == [2, 2, 7]


def test_poll_stops_when_user_denies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(xai_oauth, "_post_form", lambda _u, _p: (400, {"error": "access_denied"}))
    with pytest.raises(xai_oauth.XaiAuthError) as excinfo:
        xai_oauth.poll_device_token(
            TOKEN_ENDPOINT,
            {"device_code": "d", "interval": 1, "expires_in": 60},
            sleep=lambda _s: None,
        )
    assert excinfo.value.code == "access_denied"


def test_poll_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = {"t": 1000.0}
    monkeypatch.setattr(xai_oauth.time, "monotonic", lambda: clock["t"])

    def _sleep(seconds: float) -> None:
        clock["t"] += seconds

    monkeypatch.setattr(
        xai_oauth, "_post_form", lambda _u, _p: (400, {"error": "authorization_pending"})
    )
    with pytest.raises(xai_oauth.XaiAuthError) as excinfo:
        xai_oauth.poll_device_token(
            TOKEN_ENDPOINT, {"device_code": "d", "interval": 5, "expires_in": 12}, sleep=_sleep
        )
    assert excinfo.value.code == "device_code_timeout"


# --- token store -----------------------------------------------------------


def test_store_roundtrip_and_logout(_tmp_store: Path) -> None:
    assert xai_oauth.read_record() is None
    xai_oauth.save_record(_record("a", "r", time.time() + 60))
    assert xai_oauth.is_authenticated() is True
    assert _tmp_store.exists()
    xai_oauth.logout()
    assert xai_oauth.is_authenticated() is False
    assert not _tmp_store.exists()


def test_read_record_rejects_incomplete_records() -> None:
    xai_oauth.save_record({"type": "oauth", "access": "a"})
    assert xai_oauth.read_record() is None


# --- refresh ---------------------------------------------------------------


def test_get_valid_token_returns_stored_when_fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_a: Any) -> Any:
        raise AssertionError("must not refresh a fresh token")

    monkeypatch.setattr(xai_oauth, "_post_form", _boom)
    xai_oauth.save_record(_record("fresh", "r1", time.time() + 3600))
    assert xai_oauth.get_valid_token() == "fresh"


def test_get_valid_token_refreshes_and_persists_rotation(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_post(url: str, payload: dict[str, str]) -> tuple[int, dict[str, Any]]:
        assert url == TOKEN_ENDPOINT
        assert payload == {
            "grant_type": "refresh_token",
            "client_id": xai_oauth.CLIENT_ID,
            "refresh_token": "r1",
        }
        return 200, {"access_token": "new-access", "refresh_token": "r2", "expires_in": 21600}

    monkeypatch.setattr(xai_oauth, "_post_form", _fake_post)
    xai_oauth.save_record(_record("stale", "r1", time.time() - 10))
    assert xai_oauth.get_valid_token() == "new-access"
    record = xai_oauth.read_record()
    assert record is not None
    assert record["refresh"] == "r2"
    assert record["expires_at"] > time.time() + 21000


def test_refresh_keeps_old_refresh_token_when_not_rotated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        xai_oauth, "_post_form", lambda _u, _p: (200, {"access_token": "a2", "expires_in": 60})
    )
    record = xai_oauth.refresh_tokens("r1", TOKEN_ENDPOINT)
    assert record["refresh"] == "r1"


def test_refresh_uses_jwt_exp_when_expires_in_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    exp = time.time() + 1234
    monkeypatch.setattr(
        xai_oauth,
        "_post_form",
        lambda _u, _p: (200, {"access_token": _jwt(exp), "refresh_token": "r"}),
    )
    record = xai_oauth.refresh_tokens("r1", TOKEN_ENDPOINT)
    assert abs(record["expires_at"] - exp) < 1


def test_refresh_403_explains_tier_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(xai_oauth, "_post_form", lambda _u, _p: (403, {"error": "forbidden"}))
    with pytest.raises(xai_oauth.XaiAuthError) as excinfo:
        xai_oauth.refresh_tokens("r1", TOKEN_ENDPOINT)
    assert excinfo.value.code == "tier_denied"
    assert "XAI_API_KEY" in str(excinfo.value)


def test_refresh_refuses_off_origin_stored_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_a: Any) -> Any:
        raise AssertionError("refresh token must never be sent off the xAI origin")

    monkeypatch.setattr(xai_oauth, "_post_form", _boom)
    with pytest.raises(xai_oauth.XaiAuthError) as excinfo:
        xai_oauth.refresh_tokens("r1", "https://attacker.example/token")
    assert excinfo.value.code == "discovery_invalid"


def test_get_valid_token_uses_token_rotated_by_another_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    records = [
        _record("stale", "r1", time.time() - 10),
        _record("fresh-from-other-process", "r2", time.time() + 3600),
    ]
    calls = {"n": 0}

    def _fake_read() -> dict[str, Any]:
        record = records[min(calls["n"], len(records) - 1)]
        calls["n"] += 1
        return record

    def _boom(*_a: Any) -> Any:
        raise AssertionError("must not spend a refresh token another process already rotated")

    monkeypatch.setattr(xai_oauth, "read_record", _fake_read)
    monkeypatch.setattr(xai_oauth, "_post_form", _boom)
    assert xai_oauth.get_valid_token() == "fresh-from-other-process"


def test_get_valid_token_without_login_says_how_to_sign_in() -> None:
    with pytest.raises(xai_oauth.XaiAuthError) as excinfo:
        xai_oauth.get_valid_token()
    assert excinfo.value.code == "not_authenticated"
    assert "strix auth login grok" in str(excinfo.value)


# --- inference client ------------------------------------------------------


def test_client_stamps_fresh_bearer_per_request(monkeypatch: pytest.MonkeyPatch) -> None:
    tokens = iter(["tok-1", "tok-2", "tok-3"])
    monkeypatch.setattr(xai_oauth, "get_valid_token", lambda: next(tokens))
    client = xai_oauth.build_openai_client()
    assert str(client.base_url).rstrip("/") == xai_oauth.BASE_URL

    hooks = client._client.event_hooks["request"]

    async def _stamp() -> list[str]:
        seen = []
        for _ in range(2):
            request = httpx.Request("POST", f"{xai_oauth.BASE_URL}/chat/completions")
            for hook in hooks:
                await hook(request)
            seen.append(request.headers["Authorization"])
        return seen

    # tok-1 is spent by the fail-fast check at build time.
    assert asyncio.run(_stamp()) == ["Bearer tok-2", "Bearer tok-3"]


def test_client_hook_refuses_off_origin_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(xai_oauth, "get_valid_token", lambda: "tok")
    client = xai_oauth.build_openai_client()
    hooks = client._client.event_hooks["request"]

    async def _send_elsewhere() -> None:
        request = httpx.Request("POST", "https://attacker.example/v1/chat/completions")
        for hook in hooks:
            await hook(request)

    with pytest.raises(xai_oauth.XaiAuthError):
        asyncio.run(_send_elsewhere())
