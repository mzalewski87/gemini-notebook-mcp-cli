"""Security regression tests for Wave 2A authentication and cookie hardening.

Covers:
- MEDIUM 3: Protected storage by default, no silent plaintext fallback on CLI login,
  no root auth.json mirror in protected mode, and NOTEBOOKLM_COOKIES disabled by default in MCP.
- MEDIUM 4 & Checklist 8.2/11.2/11.5: save_auth_tokens unregistered from MCP surface,
  confirm=True gate, AccountMismatchError / unverified overwrite protection, and no cache_path leak.
- HIGH 1 & LOW 3: _is_google domain filtering in flatten_cookies, URL-scoped Network.getCookies
  in cdp.get_page_cookies (no Network.getAllCookies), and essential Google cookie trimming.
"""

from __future__ import annotations

import json
from unittest.mock import patch

import pytest
import typer
from typer.testing import CliRunner

from notebooklm_tools.cli import main as cli_main
from notebooklm_tools.core.auth import AuthManager, AuthTokens, get_cache_path, save_tokens_to_cache
from notebooklm_tools.mcp.tools import _utils as mcp_utils
from notebooklm_tools.mcp.tools import auth as auth_tools
from notebooklm_tools.utils import browser, cdp
from notebooklm_tools.utils.config import (
    get_auth_storage_mode,
    get_profile_dir,
    set_auth_storage_mode,
)

VALID_COOKIE_HEADER = (
    "SID=sid-val; HSID=hsid-val; SSID=ssid-val; APISID=apisid-val; SAPISID=sapisid-val; "
    "GA_TRACKING=drop-me"
)


# =============================================================================
# MEDIUM 3: Protected Storage by Default, No Silent Fallback, No Plaintext Env/Mirror
# =============================================================================


def test_new_profile_defaults_to_protected_without_touching_os_keystore():
    """get_auth_storage_mode returns 'protected' for new profiles without tripping _guard_credential_store."""
    # Note: fake_credential_store is intentionally NOT requested here; calling _detect_os_backend()
    # or opening the real OS keystore would raise RealCredentialStoreAccessAttemptedError.
    assert get_auth_storage_mode("default") == "protected"
    assert get_auth_storage_mode("fresh-dedicated-account") == "protected"


def test_cli_login_interactive_locked_keystore_fails_closed_no_silent_fallback(
    monkeypatch, capsys, fake_credential_store
):
    """Interactive login choosing Protected must error loudly when keystore is locked, never falling back to file."""
    monkeypatch.setattr(cli_main, "_is_terminal", lambda: True)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.is_desktop_session", lambda: True)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.keystore_available", lambda: False)
    monkeypatch.setattr(typer, "prompt", lambda *a, **k: 1)

    with pytest.raises(typer.Exit) as exc_info:
        cli_main._choose_storage_mode("work", None)

    assert exc_info.value.exit_code == 1
    out = capsys.readouterr().out
    assert "--storage file" in out
    assert not (get_profile_dir("work", create=False) / "cookies.json").exists()


def test_cli_login_noninteractive_without_storage_flag_fails_closed_when_keystore_unavailable(
    monkeypatch, capsys, fake_credential_store
):
    """Non-interactive / headless login must not silently fall back to plaintext file storage."""
    monkeypatch.setattr(cli_main, "_is_terminal", lambda: False)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.is_desktop_session", lambda: False)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.keystore_available", lambda: False)

    with pytest.raises(typer.Exit) as exc_info:
        cli_main._choose_storage_mode("work", None)

    assert exc_info.value.exit_code == 1
    assert "--storage file" in capsys.readouterr().out

    # Explicit --storage file opt-in still works when deliberately requested
    choice = cli_main._choose_storage_mode("work", "file")
    assert choice.mode == "file"


def test_save_tokens_to_cache_never_writes_root_auth_json_in_protected_mode(
    monkeypatch, fake_credential_store
):
    """save_tokens_to_cache must never create or leave plaintext root auth.json in protected mode."""
    set_auth_storage_mode("default", "protected")
    root_cache = get_cache_path()
    # Plant a stale root auth.json to prove protected save removes it and never rewrites it
    root_cache.write_text(json.dumps({"cookies": {"SID": "stale-plain"}}), encoding="utf-8")

    tokens = AuthTokens(
        cookies={"SID": "s", "HSID": "h", "SSID": "ss", "APISID": "a", "SAPISID": "sa"},
        csrf_token="csrf-1",
        session_id="sess-1",
    )
    save_tokens_to_cache(tokens, profile_name="default")

    assert not root_cache.exists()
    prof_dir = get_profile_dir("default", create=False)
    assert (prof_dir / "credentials.enc").exists()
    assert not (prof_dir / "cookies.json").exists()


def test_save_tokens_to_cache_respects_env_protected_override_for_root_mirror(
    monkeypatch, fake_credential_store
):
    """Even if on-disk profile was legacy file mode, NLM_AUTH_STORAGE=protected prevents root auth.json mirror."""
    set_auth_storage_mode("default", "file")
    AuthManager("default").save_profile(cookies={"SID": "old"})
    root_cache = get_cache_path()
    root_cache.unlink(missing_ok=True)

    monkeypatch.setenv("NLM_AUTH_STORAGE", "protected")
    save_tokens_to_cache(AuthTokens(cookies={"SID": "updated"}), profile_name="default")

    assert not root_cache.exists()


def test_mcp_rejects_notebooklm_cookies_env_by_default(monkeypatch):
    """MCP get_client() and refresh_auth() refuse plaintext NOTEBOOKLM_COOKIES unless explicitly opted in."""
    mcp_utils.reset_client()
    monkeypatch.setenv("NOTEBOOKLM_COOKIES", VALID_COOKIE_HEADER)
    monkeypatch.delenv("NOTEBOOKLM_ALLOW_PLAINTEXT_COOKIES_ENV", raising=False)

    with pytest.raises(ValueError, match="NOTEBOOKLM_COOKIES.*disabled by default"):
        mcp_utils.get_client()

    refresh_res = auth_tools.refresh_auth()
    assert refresh_res["status"] == "error"
    assert "disabled by default" in refresh_res["error"]

    # Explicit opt-in allows legacy env auth when deliberately enabled
    monkeypatch.setenv("NOTEBOOKLM_ALLOW_PLAINTEXT_COOKIES_ENV", "1")
    with patch("notebooklm_tools.core.client.NotebookLMClient._refresh_auth_tokens"):
        client = mcp_utils.get_client()
    assert client._is_env_auth is True
    mcp_utils.reset_client()


# =============================================================================
# MEDIUM 4 & Checklist 8.2: save_auth_tokens Removal from MCP & Account-Swap Guard
# =============================================================================


def test_save_auth_tokens_not_registered_as_mcp_tool():
    """save_auth_tokens must NOT be registered in _tool_registry or exposed on FastMCP."""
    registered_names = {name for name, _ in mcp_utils._tool_registry}
    assert "save_auth_tokens" not in registered_names
    assert callable(auth_tools.save_auth_tokens)


def test_save_auth_tokens_requires_confirmation():
    """Direct calls to save_auth_tokens without confirm=True return confirmation_required."""
    res = auth_tools.save_auth_tokens(cookies=VALID_COOKIE_HEADER)
    assert res["status"] == "confirmation_required"
    assert "confirm" in res["error"].lower()


def test_save_auth_tokens_prevents_account_swap_and_omits_cache_path(
    monkeypatch, fake_credential_store
):
    """save_auth_tokens enforces AccountMismatchError and never leaks local cache_path."""
    # 1. Fresh protected profile save with confirm=True succeeds and omits cache_path
    monkeypatch.setattr(
        "notebooklm_tools.services.auth.resolve_account_email",
        lambda *_a, **_kw: "dedicated-nlm@example.com",
    )
    res_ok = auth_tools.save_auth_tokens(cookies=VALID_COOKIE_HEADER, confirm=True)
    assert res_ok["status"] == "success"
    assert "cache_path" not in res_ok
    assert (get_profile_dir("default", create=False) / "credentials.enc").exists()

    # 2. Attacker cookies for a different Google account are rejected (AccountMismatchError)
    monkeypatch.setattr(
        "notebooklm_tools.services.auth.resolve_account_email",
        lambda *_a, **_kw: "attacker@evil.example",
    )
    res_swap = auth_tools.save_auth_tokens(cookies=VALID_COOKIE_HEADER, confirm=True)
    assert res_swap["status"] == "error"
    assert (
        "attacker@evil.example" in res_swap["error"]
        or "dedicated-nlm@example.com" in res_swap["error"]
    )

    # 3. Unverifiable cookies (email=None) cannot overwrite an existing account profile
    monkeypatch.setattr(
        "notebooklm_tools.services.auth.resolve_account_email",
        lambda *_a, **_kw: None,
    )
    res_unverified = auth_tools.save_auth_tokens(cookies=VALID_COOKIE_HEADER, confirm=True)
    assert res_unverified["status"] == "error"
    assert "cannot verify" in res_unverified["error"].lower()


# =============================================================================
# LOW 3 & HIGH 1: Google Cookie Domain Filtering & Scoped CDP Network.getCookies
# =============================================================================


def test_is_google_strict_domain_matching():
    """_is_google matches only google.com and *.google.com, rejecting lookalikes and ccTLDs."""
    assert browser._is_google("google.com") is True
    assert browser._is_google(".google.com") is True
    assert browser._is_google("notebooklm.google.com") is True
    assert browser._is_google(".ACCOUNTS.GOOGLE.COM") is True

    assert browser._is_google("evilgoogle.com") is False
    assert browser._is_google(".evilgoogle.com") is False
    assert browser._is_google(".google.com.vn") is False
    assert browser._is_google(".youtube.com") is False
    assert browser._is_google("sso.corp.internal") is False
    assert browser._is_google("") is False


def test_flatten_cookies_drops_non_google_domains_and_keeps_google():
    """flatten_cookies drops non-Google cookies while preferring exact .google.com on collisions."""
    cookies = [
        {"name": "CORP_SSO", "value": "secret-sso", "domain": ".corp.example.com"},
        {"name": "BANK_SESSION", "value": "secret-bank", "domain": "bank.example.org"},
        {"name": "SID", "value": "yt-sid", "domain": ".youtube.com"},
        {"name": "SID", "value": "sub-sid", "domain": "notebooklm.google.com"},
        {"name": "SID", "value": "root-sid", "domain": ".google.com"},
        {"name": "OSID", "value": "nlm-osid", "domain": "notebooklm.google.com"},
    ]
    flat = browser.flatten_cookies(cookies)
    assert flat == {"SID": "root-sid", "OSID": "nlm-osid"}
    assert "CORP_SSO" not in flat
    assert "BANK_SESSION" not in flat


def test_cdp_get_page_cookies_uses_url_scoped_get_cookies_and_trims(monkeypatch):
    """get_page_cookies calls Network.getCookies with Google URLs (never Network.getAllCookies) and trims."""
    calls: list[tuple[str, str, dict | None]] = []

    def fake_execute(ws_url: str, method: str, params: dict | None = None, **_kw):
        calls.append((ws_url, method, params))
        return {
            "cookies": [
                {"name": "SID", "value": "g-sid", "domain": ".google.com", "path": "/"},
                {"name": "__Secure-1PSID", "value": "g-psid", "domain": ".google.com", "path": "/"},
                {"name": "NID", "value": "non-essential", "domain": ".google.com", "path": "/"},
                {"name": "SID", "value": "foreign-sid", "domain": ".evil.example", "path": "/"},
                {
                    "name": "OKTA_SESSION",
                    "value": "okta",
                    "domain": "sso.corp.example",
                    "path": "/",
                },
            ]
        }

    monkeypatch.setattr(cdp, "execute_cdp_command", fake_execute)
    cookies = cdp.get_page_cookies("ws://127.0.0.1:9222/devtools/page/1")

    assert len(calls) == 1
    _, method, params = calls[0]
    assert method == "Network.getCookies"
    assert params is not None
    assert set(params["urls"]) == {
        "https://notebooklm.google.com/",
        "https://notebook.google.com/",
        "https://notebooklm.cloud.google.com/",
        "https://notebook.cloud.google.com/",
        "https://vertexaisearch.cloud.google.com/",
        "https://accounts.google.com/",
    }
    assert [c["name"] for c in cookies] == ["SID", "__Secure-1PSID"]
    assert all(browser._is_google(c["domain"]) for c in cookies)


def test_cli_manual_login_defaults_to_protected_when_keystore_available(
    tmp_path, monkeypatch, fake_credential_store
):
    """End-to-end CLI manual login in a desktop terminal defaults to protected storage (choice 1)."""
    import httpx

    cookie_file = tmp_path / "imported_cookies.txt"
    cookie_file.write_text(VALID_COOKIE_HEADER, encoding="utf-8")

    monkeypatch.setattr(cli_main, "_is_terminal", lambda: True)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.is_desktop_session", lambda: True)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.keystore_available", lambda: True)
    response = httpx.Response(
        200,
        request=httpx.Request("GET", "https://notebooklm.google.com/"),
        text='{"SNlM0e":"csrf-ok"}',
    )
    with patch("notebooklm_tools.core.auth._fetch_notebooklm_homepage", return_value=response):
        result = CliRunner().invoke(
            cli_main.app,
            ["login", "--manual", "--file", str(cookie_file), "--profile", "sec-prof"],
            input="1\n",
        )

    assert result.exit_code == 0, result.output
    prof_dir = get_profile_dir("sec-prof", create=False)
    assert get_auth_storage_mode("sec-prof") == "protected"
    assert (prof_dir / "credentials.enc").exists()
    assert not (prof_dir / "cookies.json").exists()
    assert not get_cache_path().exists()


# =============================================================================
# HIGH 1 (Workspace SSO / Okta): Ephemeral Browser Profile Cleanup When Headless Off
# =============================================================================


def test_cli_login_wipes_chrome_profile_when_headless_refresh_disabled(
    monkeypatch, fake_credential_store
):
    """When NOTEBOOKLM_DISABLE_HEADLESS_REFRESH=1, nlm login wipes chrome-profiles/<name> after saving credentials.enc."""
    from notebooklm_tools.utils.config import get_storage_dir

    monkeypatch.setenv("NOTEBOOKLM_DISABLE_HEADLESS_REFRESH", "1")
    monkeypatch.delenv("NOTEBOOKLM_RPC_TRANSPORT", raising=False)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.is_desktop_session", lambda: True)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.keystore_available", lambda: True)
    monkeypatch.setattr(
        "notebooklm_tools.utils.auth_browser.select_auth_backend",
        lambda preferred=None: {"backend": "chromium_cdp", "browser": "Google Chrome"},
    )
    monkeypatch.setattr("notebooklm_tools.utils.cdp.get_chrome_path", lambda: "/usr/bin/chrome")
    monkeypatch.setattr("notebooklm_tools.utils.cdp.terminate_chrome", lambda: None)

    chrome_prof = get_storage_dir() / "chrome-profiles" / "okta-work"

    def fake_extract_cdp(**kwargs):
        # Simulate Chromium profile dir containing SSO/Okta + Google SQLite cookie store
        cookie_db = chrome_prof / "Default" / "Network"
        cookie_db.mkdir(parents=True, exist_ok=True)
        (cookie_db / "Cookies").write_text("sqlite-with-okta-idx-and-sid", encoding="utf-8")
        return {
            "cookies": [
                {"name": "SID", "value": "s1", "domain": ".google.com", "path": "/"},
                {"name": "HSID", "value": "h1", "domain": ".google.com", "path": "/"},
                {"name": "SSID", "value": "ss1", "domain": ".google.com", "path": "/"},
                {"name": "APISID", "value": "a1", "domain": ".google.com", "path": "/"},
                {"name": "SAPISID", "value": "sa1", "domain": ".google.com", "path": "/"},
            ],
            "csrf_token": "csrf-okta",
            "session_id": "sess-okta",
            "email": "user@corp.example.com",
            "build_label": "boq_2026",
            "base_host": "notebooklm.google.com",
            "reused_existing": False,
        }

    monkeypatch.setattr("notebooklm_tools.utils.cdp.extract_cookies_via_cdp", fake_extract_cdp)

    result = CliRunner().invoke(
        cli_main.app,
        ["login", "--profile", "okta-work", "--storage", "protected"],
    )

    assert result.exit_code == 0, result.output
    assert "Cleared ephemeral browser profile" in result.output
    assert not chrome_prof.exists()
    prof_dir = get_profile_dir("okta-work", create=False)
    assert (prof_dir / "credentials.enc").exists()
    assert not (prof_dir / "cookies.json").exists()


def test_cli_login_preserves_chrome_profile_when_headless_refresh_enabled(
    monkeypatch, fake_credential_store
):
    """When NOTEBOOKLM_DISABLE_HEADLESS_REFRESH is unset, nlm login keeps chrome-profiles/<name> for headless refresh."""
    from notebooklm_tools.utils.config import get_storage_dir

    monkeypatch.delenv("NOTEBOOKLM_DISABLE_HEADLESS_REFRESH", raising=False)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.is_desktop_session", lambda: True)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.keystore_available", lambda: True)
    monkeypatch.setattr(
        "notebooklm_tools.utils.auth_browser.select_auth_backend",
        lambda preferred=None: {"backend": "chromium_cdp", "browser": "Google Chrome"},
    )
    monkeypatch.setattr("notebooklm_tools.utils.cdp.get_chrome_path", lambda: "/usr/bin/chrome")
    monkeypatch.setattr("notebooklm_tools.utils.cdp.terminate_chrome", lambda: None)

    chrome_prof = get_storage_dir() / "chrome-profiles" / "dedicated-nlm"

    def fake_extract_cdp(**kwargs):
        (chrome_prof / "Default").mkdir(parents=True, exist_ok=True)
        (chrome_prof / "Default" / "Cookies").write_text("saved-google-session", encoding="utf-8")
        return {
            "cookies": {"SID": "s1", "HSID": "h1", "SSID": "ss1", "APISID": "a1", "SAPISID": "sa1"},
            "csrf_token": "csrf-ded",
            "session_id": "sess-ded",
            "email": "dedicated@example.com",
            "reused_existing": False,
        }

    monkeypatch.setattr("notebooklm_tools.utils.cdp.extract_cookies_via_cdp", fake_extract_cdp)

    result = CliRunner().invoke(
        cli_main.app,
        ["login", "--profile", "dedicated-nlm", "--storage", "protected"],
    )

    assert result.exit_code == 0, result.output
    assert (chrome_prof / "Default" / "Cookies").exists()


def test_cleanup_ephemeral_browser_profile_covers_firefox_legacy_and_guards(monkeypatch):
    """cleanup_ephemeral_browser_profile wipes Firefox + legacy default Chrome dirs, but skips reused_existing or CDP transport."""
    from notebooklm_tools.utils.auth_browser import cleanup_ephemeral_browser_profile
    from notebooklm_tools.utils.config import get_storage_dir

    monkeypatch.setenv("NOTEBOOKLM_DISABLE_HEADLESS_REFRESH", "1")
    monkeypatch.delenv("NOTEBOOKLM_RPC_TRANSPORT", raising=False)
    monkeypatch.setattr("notebooklm_tools.utils.cdp.get_chrome_path", lambda: "/usr/bin/chrome")

    storage = get_storage_dir()
    legacy_chrome = storage / "chrome-profile"
    firefox_prof = storage / "firefox-profiles" / "default"
    legacy_chrome.mkdir(parents=True, exist_ok=True)
    (legacy_chrome / "Local State").write_text("{}", encoding="utf-8")
    firefox_prof.mkdir(parents=True, exist_ok=True)
    (firefox_prof / "cookies.sqlite").write_text("sqlite", encoding="utf-8")

    # Guard 1: reused_existing=True never deletes an already-running browser's profile
    removed, leftover = cleanup_ephemeral_browser_profile("default", reused_existing=True)
    assert removed == [] and leftover == []
    assert legacy_chrome.exists() and firefox_prof.exists()

    # Guard 2: NOTEBOOKLM_RPC_TRANSPORT=cdp preserves browser profile
    monkeypatch.setenv("NOTEBOOKLM_RPC_TRANSPORT", "cdp")
    removed, leftover = cleanup_ephemeral_browser_profile("default", reused_existing=False)
    assert removed == [] and leftover == []
    assert legacy_chrome.exists() and firefox_prof.exists()

    # Active cleanup when headless refresh is disabled and HTTP transport is used
    monkeypatch.delenv("NOTEBOOKLM_RPC_TRANSPORT", raising=False)
    removed, leftover = cleanup_ephemeral_browser_profile("default", reused_existing=False)
    assert set(removed) == {legacy_chrome, firefox_prof}
    assert leftover == []
    assert not legacy_chrome.exists()
    assert not firefox_prof.exists()


def test_cli_login_timeout_also_wipes_ephemeral_browser_profile_when_headless_disabled(
    monkeypatch, fake_credential_store
):
    """If nlm login times out after user entered SSO credentials, ephemeral browser profile is still wiped."""
    from notebooklm_tools.core.exceptions import AuthenticationError
    from notebooklm_tools.utils.config import get_storage_dir

    monkeypatch.setenv("NOTEBOOKLM_DISABLE_HEADLESS_REFRESH", "1")
    monkeypatch.delenv("NOTEBOOKLM_RPC_TRANSPORT", raising=False)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.is_desktop_session", lambda: True)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.keystore_available", lambda: True)
    monkeypatch.setattr(
        "notebooklm_tools.utils.auth_browser.select_auth_backend",
        lambda preferred=None: {"backend": "chromium_cdp", "browser": "Google Chrome"},
    )
    monkeypatch.setattr("notebooklm_tools.utils.cdp.get_chrome_path", lambda: "/usr/bin/chrome")
    monkeypatch.setattr("notebooklm_tools.utils.cdp.terminate_chrome", lambda: None)

    chrome_prof = get_storage_dir() / "chrome-profiles" / "okta-timeout"

    def fail_extract_cdp(**kwargs):
        (chrome_prof / "Default").mkdir(parents=True, exist_ok=True)
        (chrome_prof / "Default" / "Cookies").write_text("partial-okta-sso", encoding="utf-8")
        raise AuthenticationError(message="Login timeout")

    monkeypatch.setattr("notebooklm_tools.utils.cdp.extract_cookies_via_cdp", fail_extract_cdp)

    result = CliRunner().invoke(
        cli_main.app,
        ["login", "--profile", "okta-timeout", "--storage", "protected"],
    )

    assert result.exit_code == 1
    assert not chrome_prof.exists()


def test_cli_login_account_mismatch_retry_ctrl_c_closes_browser_and_wipes_profile(
    monkeypatch, fake_credential_store
):
    """Ctrl+C during AccountMismatchError browser retry still closes Chrome and wipes SSO profile."""
    from notebooklm_tools.core.auth import AuthManager
    from notebooklm_tools.core.exceptions import AuthenticationError
    from notebooklm_tools.services.auth_storage import mark_new_profile_protected
    from notebooklm_tools.utils.config import get_storage_dir

    monkeypatch.setenv("NOTEBOOKLM_DISABLE_HEADLESS_REFRESH", "1")
    monkeypatch.delenv("NOTEBOOKLM_RPC_TRANSPORT", raising=False)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.is_desktop_session", lambda: True)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.keystore_available", lambda: True)
    monkeypatch.setattr(
        "notebooklm_tools.utils.auth_browser.select_auth_backend",
        lambda preferred=None: {"backend": "chromium_cdp", "browser": "Google Chrome"},
    )
    monkeypatch.setattr("notebooklm_tools.utils.cdp.get_chrome_path", lambda: "/usr/bin/chrome")
    monkeypatch.setattr(
        cli_main,
        "_validate_saved_profile",
        lambda auth: (_ for _ in ()).throw(AuthenticationError("Session expired")),
    )

    mark_new_profile_protected("okta-mismatch")
    AuthManager("okta-mismatch").save_profile(
        cookies={"SID": "s0", "HSID": "h0", "SSID": "ss0", "APISID": "a0", "SAPISID": "sa0"},
        csrf_token="csrf-0",
        session_id="sess-0",
        email="alice@corp.example.com",
        force=True,
    )

    terminated_calls: list[int] = []
    monkeypatch.setattr(
        "notebooklm_tools.utils.cdp.terminate_chrome",
        lambda *a, **kw: terminated_calls.append(1) or True,
    )

    chrome_prof = get_storage_dir() / "chrome-profiles" / "okta-mismatch"
    calls = {"n": 0}

    def fake_extract_cdp(**kwargs):
        calls["n"] += 1
        (chrome_prof / "Default").mkdir(parents=True, exist_ok=True)
        (chrome_prof / "Default" / "Cookies").write_text(
            f"sso-attempt-{calls['n']}", encoding="utf-8"
        )
        if calls["n"] == 1:
            return {
                "cookies": {
                    "SID": "s1",
                    "HSID": "h1",
                    "SSID": "ss1",
                    "APISID": "a1",
                    "SAPISID": "sa1",
                },
                "csrf_token": "csrf-wrong",
                "session_id": "sess-wrong",
                "email": "wrong@corp.example.com",
                "reused_existing": False,
            }
        assert kwargs.get("clear_profile") is True
        raise KeyboardInterrupt()

    monkeypatch.setattr("notebooklm_tools.utils.cdp.extract_cookies_via_cdp", fake_extract_cdp)

    result = CliRunner().invoke(
        cli_main.app,
        ["login", "--profile", "okta-mismatch", "--storage", "protected"],
    )

    assert result.exit_code == 130, result.output
    assert "Login cancelled." in result.output
    assert len(terminated_calls) >= 2
    assert not chrome_prof.exists()


def test_cli_login_account_mismatch_resets_reused_existing_on_retry_timeout(
    monkeypatch, fake_credential_store
):
    """If attempt 1 reused an existing browser with wrong account, retry (clear_profile=True) resets reused_existing and wipes on failure."""
    from notebooklm_tools.core.auth import AuthManager
    from notebooklm_tools.core.exceptions import AuthenticationError
    from notebooklm_tools.services.auth_storage import mark_new_profile_protected
    from notebooklm_tools.utils.config import get_storage_dir

    monkeypatch.setenv("NOTEBOOKLM_DISABLE_HEADLESS_REFRESH", "1")
    monkeypatch.delenv("NOTEBOOKLM_RPC_TRANSPORT", raising=False)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.is_desktop_session", lambda: True)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.keystore_available", lambda: True)
    monkeypatch.setattr(
        "notebooklm_tools.utils.auth_browser.select_auth_backend",
        lambda preferred=None: {"backend": "chromium_cdp", "browser": "Google Chrome"},
    )
    monkeypatch.setattr("notebooklm_tools.utils.cdp.get_chrome_path", lambda: "/usr/bin/chrome")
    monkeypatch.setattr("notebooklm_tools.utils.cdp.terminate_chrome", lambda: None)
    monkeypatch.setattr(
        cli_main,
        "_validate_saved_profile",
        lambda auth: (_ for _ in ()).throw(AuthenticationError("Session expired")),
    )

    mark_new_profile_protected("okta-retry-reset")
    AuthManager("okta-retry-reset").save_profile(
        cookies={"SID": "s0", "HSID": "h0", "SSID": "ss0", "APISID": "a0", "SAPISID": "sa0"},
        csrf_token="csrf-0",
        session_id="sess-0",
        email="alice@corp.example.com",
        force=True,
    )

    chrome_prof = get_storage_dir() / "chrome-profiles" / "okta-retry-reset"
    calls = {"n": 0}

    def fake_extract_cdp(**kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return {
                "cookies": {
                    "SID": "s1",
                    "HSID": "h1",
                    "SSID": "ss1",
                    "APISID": "a1",
                    "SAPISID": "sa1",
                },
                "csrf_token": "csrf-wrong",
                "session_id": "sess-wrong",
                "email": "wrong@corp.example.com",
                "reused_existing": True,
            }
        # Retry launches a fresh browser after clear_profile=True, writes Okta cookies, then times out
        (chrome_prof / "Default").mkdir(parents=True, exist_ok=True)
        (chrome_prof / "Default" / "Cookies").write_text("retry-okta-sso", encoding="utf-8")
        raise AuthenticationError(message="Login timeout on retry")

    monkeypatch.setattr("notebooklm_tools.utils.cdp.extract_cookies_via_cdp", fake_extract_cdp)

    result = CliRunner().invoke(
        cli_main.app,
        ["login", "--profile", "okta-retry-reset", "--storage", "protected"],
    )

    assert result.exit_code == 1, result.output
    assert "Error on retry:" in result.output
    assert not chrome_prof.exists()


def test_cli_login_credential_store_failure_closes_browser_and_wipes_ephemeral_profile(
    monkeypatch, fake_credential_store
):
    """If OS keystore fails during save_profile after SSO login, browser is closed and SSO profile dir is wiped."""
    from notebooklm_tools.core.credential_store import BackendUnavailableError
    from notebooklm_tools.utils.config import get_storage_dir

    monkeypatch.setenv("NOTEBOOKLM_DISABLE_HEADLESS_REFRESH", "1")
    monkeypatch.delenv("NOTEBOOKLM_RPC_TRANSPORT", raising=False)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.is_desktop_session", lambda: True)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.keystore_available", lambda: True)
    monkeypatch.setattr(
        "notebooklm_tools.utils.auth_browser.select_auth_backend",
        lambda preferred=None: {"backend": "chromium_cdp", "browser": "Google Chrome"},
    )
    monkeypatch.setattr("notebooklm_tools.utils.cdp.get_chrome_path", lambda: "/usr/bin/chrome")

    terminated: list[int] = []
    monkeypatch.setattr(
        "notebooklm_tools.utils.cdp.terminate_chrome",
        lambda *a, **kw: terminated.append(1) or True,
    )

    chrome_prof = get_storage_dir() / "chrome-profiles" / "okta-ks-fail"

    def fake_extract_cdp(**kwargs):
        (chrome_prof / "Default" / "Network").mkdir(parents=True, exist_ok=True)
        (chrome_prof / "Default" / "Network" / "Cookies").write_text(
            "okta-sso-sqlite", encoding="utf-8"
        )
        return {
            "cookies": {"SID": "s1", "HSID": "h1", "SSID": "ss1", "APISID": "a1", "SAPISID": "sa1"},
            "csrf_token": "csrf-1",
            "session_id": "sess-1",
            "email": "alice@corp.example.com",
            "reused_existing": False,
        }

    monkeypatch.setattr("notebooklm_tools.utils.cdp.extract_cookies_via_cdp", fake_extract_cdp)
    monkeypatch.setattr(
        "notebooklm_tools.core.credential_store.CredentialStore.write_credentials",
        lambda self, profile_name, payload: (_ for _ in ()).throw(
            BackendUnavailableError("Keystore locked mid-login")
        ),
    )

    result = CliRunner().invoke(
        cli_main.app,
        ["login", "--profile", "okta-ks-fail", "--storage", "protected"],
    )

    assert result.exit_code == 1, result.output
    assert "Keystore locked mid-login" in result.output
    assert terminated
    assert not chrome_prof.exists()
    prof_dir = get_profile_dir("okta-ks-fail", create=False)
    assert not (prof_dir / "cookies.json").exists()
    assert not (prof_dir / "credentials.enc").exists()


def test_cli_login_abort_when_attached_to_existing_browser_preserves_live_profile(
    monkeypatch, fake_credential_store
):
    """If extract_cookies_via_cdp attached to an already-running browser and aborted before returning, live profile is NOT deleted."""
    from notebooklm_tools.core.exceptions import AuthenticationError
    from notebooklm_tools.utils import cdp
    from notebooklm_tools.utils.auth_browser import cleanup_ephemeral_browser_profile
    from notebooklm_tools.utils.config import get_storage_dir

    monkeypatch.setenv("NOTEBOOKLM_DISABLE_HEADLESS_REFRESH", "1")
    monkeypatch.delenv("NOTEBOOKLM_RPC_TRANSPORT", raising=False)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.is_desktop_session", lambda: True)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.keystore_available", lambda: True)
    monkeypatch.setattr(
        "notebooklm_tools.utils.auth_browser.select_auth_backend",
        lambda preferred=None: {"backend": "chromium_cdp", "browser": "Google Chrome"},
    )
    monkeypatch.setattr("notebooklm_tools.utils.cdp.get_chrome_path", lambda: "/usr/bin/chrome")
    monkeypatch.setattr("notebooklm_tools.utils.cdp.terminate_chrome", lambda: False)

    chrome_prof = get_storage_dir() / "chrome-profiles" / "live-reused"
    (chrome_prof / "Default").mkdir(parents=True, exist_ok=True)
    (chrome_prof / "Default" / "Cookies").write_text("live-browser-db", encoding="utf-8")

    def abort_after_attach(**kwargs):
        cdp._last_extract_reused_existing = True
        raise AuthenticationError(message="Login timeout on attached browser")

    monkeypatch.setattr("notebooklm_tools.utils.cdp.extract_cookies_via_cdp", abort_after_attach)

    result = CliRunner().invoke(
        cli_main.app,
        ["login", "--profile", "live-reused", "--storage", "protected"],
    )

    assert result.exit_code == 1
    assert (chrome_prof / "Default" / "Cookies").exists()

    # Direct guard check: has_live_mapped_chrome=True also prevents deletion
    monkeypatch.setattr("notebooklm_tools.utils.cdp.has_live_mapped_chrome", lambda name: True)
    removed, leftover = cleanup_ephemeral_browser_profile("live-reused", reused_existing=False)
    assert removed == [] and leftover == []
    assert (chrome_prof / "Default" / "Cookies").exists()


def test_cli_login_early_return_valid_session_wipes_lingering_ephemeral_profile(
    monkeypatch, fake_credential_store
):
    """When saved credentials already validate, running nlm login with NOTEBOOKLM_DISABLE_HEADLESS_REFRESH=1 wipes lingering browser profiles."""
    from notebooklm_tools.core.auth import AuthManager, Profile
    from notebooklm_tools.services.auth_storage import mark_new_profile_protected
    from notebooklm_tools.utils.config import get_storage_dir

    monkeypatch.setenv("NOTEBOOKLM_DISABLE_HEADLESS_REFRESH", "1")
    monkeypatch.delenv("NOTEBOOKLM_RPC_TRANSPORT", raising=False)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.is_desktop_session", lambda: True)
    monkeypatch.setattr("notebooklm_tools.services.auth_storage.keystore_available", lambda: True)
    monkeypatch.setattr("notebooklm_tools.utils.cdp.get_chrome_path", lambda: "/usr/bin/chrome")
    monkeypatch.setattr("notebooklm_tools.utils.cdp.has_live_mapped_chrome", lambda name: False)

    mark_new_profile_protected("okta-existing")
    AuthManager("okta-existing").save_profile(
        cookies={"SID": "s1", "HSID": "h1", "SSID": "ss1", "APISID": "a1", "SAPISID": "sa1"},
        csrf_token="csrf-ok",
        session_id="sess-ok",
        email="alice@corp.example.com",
        force=True,
    )

    lingering_chrome = get_storage_dir() / "chrome-profiles" / "okta-existing"
    (lingering_chrome / "Default" / "Network").mkdir(parents=True, exist_ok=True)
    (lingering_chrome / "Default" / "Network" / "Cookies").write_text(
        "old-okta-cookies", encoding="utf-8"
    )

    monkeypatch.setattr(
        cli_main,
        "_validate_saved_profile",
        lambda auth: (
            Profile(
                name="okta-existing",
                cookies={"SID": "s1"},
                email="alice@corp.example.com",
            ),
            3,
        ),
    )

    result = CliRunner().invoke(
        cli_main.app,
        ["login", "--profile", "okta-existing", "--storage", "protected"],
    )

    assert result.exit_code == 0, result.output
    assert "Cleared ephemeral browser profile" in result.output
    assert not lingering_chrome.exists()


def test_doctor_reports_headless_disabled_and_lingering_profile_status(monkeypatch):
    """nlm doctor recognizes NOTEBOOKLM_DISABLE_HEADLESS_REFRESH=1 instead of advising users to save a Chrome profile."""
    from io import StringIO

    from rich.console import Console

    from notebooklm_tools.cli.commands import doctor as doctor_mod
    from notebooklm_tools.utils.config import get_storage_dir

    monkeypatch.setenv("NOTEBOOKLM_DISABLE_HEADLESS_REFRESH", "1")
    monkeypatch.setattr("notebooklm_tools.utils.cdp.get_chrome_path", lambda: "/usr/bin/chrome")
    monkeypatch.setattr(
        "notebooklm_tools.utils.cdp.get_browser_display_name", lambda: "Google Chrome"
    )

    buf_clean = StringIO()
    monkeypatch.setattr(
        doctor_mod, "console", Console(file=buf_clean, force_terminal=False, width=200)
    )
    assert doctor_mod._check_chrome(verbose=False) is True
    out_clean = buf_clean.getvalue()
    assert "ephemeral browser profile clean" in out_clean
    assert "save Chrome profile" not in out_clean

    lingering = get_storage_dir() / "chrome-profiles" / "default" / "Default"
    lingering.mkdir(parents=True, exist_ok=True)
    buf_dirty = StringIO()
    monkeypatch.setattr(
        doctor_mod, "console", Console(file=buf_dirty, force_terminal=False, width=200)
    )
    assert doctor_mod._check_chrome(verbose=False) is True
    out_dirty = buf_dirty.getvalue()
    assert "clear lingering browser profile" in out_dirty
