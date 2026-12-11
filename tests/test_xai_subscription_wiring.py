"""Grok subscription (``grok-sub/<model>``) wiring: provider, config, env check, CLI."""

from __future__ import annotations

import importlib
import time
from typing import TYPE_CHECKING, Any

import pytest
from agents import OpenAIChatCompletionsModel

from strix.config import codex, models, xai_oauth
from strix.config.settings import LlmSettings, Settings
from strix.interface import auth_cli, environment, scan_setup, utils
from strix.llm import context_budget


main_module = importlib.import_module("strix.interface.main")


if TYPE_CHECKING:
    from pathlib import Path


def _signed_in() -> None:
    xai_oauth.save_record(
        {
            "type": "oauth",
            "provider": "xai",
            "access": "tok",
            "refresh": "r1",
            "expires_at": time.time() + 3600,
            "token_endpoint": "https://auth.x.ai/oauth2/token",
        }
    )


@pytest.fixture(autouse=True)
def _tmp_stores(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(xai_oauth, "AUTH_PATH", tmp_path / ".strix" / "xai-auth.json")
    monkeypatch.setattr(codex, "AUTH_PATH", tmp_path / ".strix" / "subscription-auth.json")
    monkeypatch.setattr(xai_oauth, "_subscription_client", None)


def _settings(model: str, **llm: Any) -> Settings:
    return Settings(llm=LlmSettings(model=model, **llm))


# --- provider --------------------------------------------------------------


def test_provider_routes_grok_sub_to_xai_chat_completions(monkeypatch: pytest.MonkeyPatch) -> None:
    _signed_in()
    monkeypatch.setattr(models, "load_settings", lambda: _settings("grok-sub/grok-4"))
    model = models.StrixProvider().get_model("grok-sub/grok-4")
    while not isinstance(model, OpenAIChatCompletionsModel):
        model = model._inner  # unwrap turn guard and request logging
    assert model.model == "grok-4"
    assert str(model._client.base_url).rstrip("/") == xai_oauth.BASE_URL


def test_grok_sub_never_routes_through_litellm() -> None:
    assert models.routes_through_litellm("grok-sub/grok-4") is False


def test_sdk_defaults_skip_api_key_setup_for_grok_sub(monkeypatch: pytest.MonkeyPatch) -> None:
    import litellm  # noqa: PLC0415

    monkeypatch.setattr(litellm, "api_key", None)
    models.configure_sdk_model_defaults(_settings("grok-sub/grok-4", api_key="sk-should-not-leak"))
    assert litellm.api_key is None


@pytest.mark.parametrize("api_base", [None, "https://gw.example/v1"])
@pytest.mark.parametrize(
    ("main", "other"),
    [
        ("grok-sub/grok-4", "chatgpt/gpt-5"),
        ("chatgpt/gpt-5", "grok-sub/grok-4"),
        ("grok-sub/grok-4", "xai/grok-4"),
        ("xai/grok-4", "grok-sub/grok-4"),
    ],
)
def test_effort_models_never_mix_grok_sub_with_other_providers(
    main: str, other: str, api_base: str | None
) -> None:
    settings = _settings(main, api_base=api_base)
    settings.llm.effort_models = [other]
    with pytest.raises(ValueError, match="different provider"):
        models.resolve_effort_models(main, settings)


def test_effort_models_accept_other_grok_sub_models() -> None:
    settings = _settings("grok-sub/grok-4")
    settings.llm.effort_models = ["grok-sub/grok-code-fast-1"]
    assert models.resolve_effort_models("grok-sub/grok-4", settings) == [
        "grok-sub/grok-code-fast-1"
    ]


# --- environment check -----------------------------------------------------


def test_environment_check_requires_grok_sign_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(environment, "load_settings", lambda: _settings("grok-sub/grok-4"))
    monkeypatch.setattr(environment, "report_error", lambda *_a, **_k: None)
    with pytest.raises(SystemExit):
        environment.validate_environment()


def test_environment_check_passes_when_signed_in(monkeypatch: pytest.MonkeyPatch) -> None:
    _signed_in()
    monkeypatch.setattr(environment, "load_settings", lambda: _settings("grok-sub/grok-4"))
    environment.validate_environment()


# --- strix auth ------------------------------------------------------------


@pytest.mark.parametrize("provider", ["grok", "xai", "Grok"])
def test_login_grok_runs_device_flow_and_saves(
    provider: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        xai_oauth, "discover_token_endpoint", lambda: "https://auth.x.ai/oauth2/token"
    )
    monkeypatch.setattr(
        xai_oauth,
        "request_device_code",
        lambda: {
            "device_code": "dev",
            "user_code": "ABCD-EFGH",
            "verification_uri": "https://accounts.x.ai/device",
            "verification_uri_complete": "https://accounts.x.ai/device?code=ABCD-EFGH",
            "expires_in": 600,
            "interval": 5,
        },
    )

    def _poll(endpoint: str, device: dict[str, Any], **_k: Any) -> dict[str, Any]:
        assert device["device_code"] == "dev"
        return {
            "type": "oauth",
            "provider": "xai",
            "access": "a",
            "refresh": "r",
            "expires_at": time.time() + 900,
            "token_endpoint": endpoint,
        }

    monkeypatch.setattr(xai_oauth, "poll_device_token", _poll)
    monkeypatch.setattr(auth_cli.webbrowser, "open", lambda *_a, **_k: False)

    def _no_chatgpt_flow(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("the ChatGPT OAuth flow must not run for grok")

    monkeypatch.setattr(auth_cli, "_run_oauth_flow", _no_chatgpt_flow)
    assert auth_cli.run_auth(["login", provider]) == 0
    assert xai_oauth.is_authenticated()
    assert not codex.is_authenticated()


def test_login_grok_reports_tier_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    def _denied() -> str:
        raise xai_oauth.XaiAuthError("tier_denied", "HTTP 403 ... set XAI_API_KEY")

    monkeypatch.setattr(xai_oauth, "discover_token_endpoint", _denied)
    assert auth_cli.run_auth(["login", "grok"]) == 1
    assert not xai_oauth.is_authenticated()


def test_status_counts_a_grok_sign_in() -> None:
    assert auth_cli.run_auth(["status"]) == 1
    _signed_in()
    assert auth_cli.run_auth(["status"]) == 0


def test_logout_grok_keeps_chatgpt() -> None:
    _signed_in()
    codex.save_record({"type": "oauth", "access": "a", "refresh": "r", "account_id": "acct"})
    assert auth_cli.run_auth(["logout", "grok"]) == 0
    assert not xai_oauth.is_authenticated()
    assert codex.is_authenticated()


def test_bare_logout_removes_both() -> None:
    _signed_in()
    codex.save_record({"type": "oauth", "access": "a", "refresh": "r", "account_id": "acct"})
    assert auth_cli.run_auth(["logout"]) == 0
    assert not xai_oauth.is_authenticated()
    assert not codex.is_authenticated()


# --- model metadata --------------------------------------------------------


def test_catalog_lookups_treat_grok_sub_as_xai() -> None:
    context_budget._model_info.cache_clear()
    assert context_budget.context_window("grok-sub/grok-code-fast-1") == 256_000
    assert models.model_supports_reasoning("grok-sub/grok-code-fast-1") is True


# --- interface details -----------------------------------------------------


def test_preflight_never_checks_api_key_for_grok_sub() -> None:
    names = [name for name, _ in scan_setup._header_candidates("", "grok-sub/grok-4", "sk-x", None)]
    assert names == []


def test_subscription_label_names_the_right_plan() -> None:
    assert utils.subscription_label("grok-sub/grok-4") == "Grok subscription"
    assert utils.subscription_label("chatgpt/gpt-5.4") == "ChatGPT subscription"


def test_error_hint_for_expired_grok_sign_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(main_module, "load_settings", lambda: _settings("grok-sub/grok-4"))
    hint = main_module._subscription_error_hint(RuntimeError("Error code: 401 - unauthorized"))
    assert hint is not None
    assert "strix auth login grok" in hint
    tier = main_module._subscription_error_hint(RuntimeError("Error code: 403 - forbidden"))
    assert tier is not None
    assert "XAI_API_KEY" in tier
