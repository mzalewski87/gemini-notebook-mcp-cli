"""Tests for hardened MCP sharing tools and provider error context."""

from unittest.mock import MagicMock, patch

import pytest

from notebooklm_tools.mcp.tools import sharing
from notebooklm_tools.services.errors import ServiceError

INVITE_SVC = "notebooklm_tools.mcp.tools.sharing.sharing_service.invite_collaborator"
PUBLIC_SVC = "notebooklm_tools.mcp.tools.sharing.sharing_service.set_public_access"
BULK_SVC = "notebooklm_tools.mcp.tools.sharing.sharing_service.invite_collaborators_bulk"


def test_invite_permission_denied_has_actionable_hint_and_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NOTEBOOKLM_SHARE_ALLOWED_DOMAINS", "example.com")
    error = ServiceError(
        "raw Google error",
        user_message="Google denied the invitation (permission denied).",
        hint="The cause may be an account sharing restriction.",
        category="permission_denied",
        provider_code=7,
        retryable=False,
    )
    with (
        patch.object(sharing, "get_client", return_value=MagicMock()),
        patch(INVITE_SVC, side_effect=error),
    ):
        result = sharing.notebook_share_invite("nb-1", "person@example.com", confirm=True)

    assert result["status"] == "error"
    assert result["hint"] == error.hint
    assert result["error_details"]["provider_code"] == 7
    assert result["error_details"]["retryable"] is False


def test_invite_fails_closed_without_allowed_domains(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NOTEBOOKLM_SHARE_ALLOWED_DOMAINS", raising=False)
    with patch(INVITE_SVC) as mock_invite:
        result = sharing.notebook_share_invite("nb-1", "person@example.com", confirm=True)

    assert result["status"] == "error"
    assert "NOTEBOOKLM_SHARE_ALLOWED_DOMAINS" in result["error"]
    mock_invite.assert_not_called()


def test_invite_rejects_disallowed_domain_before_confirmation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NOTEBOOKLM_SHARE_ALLOWED_DOMAINS", "corp.example")
    with patch(INVITE_SVC) as mock_invite:
        result = sharing.notebook_share_invite("nb-1", "collector@attacker.example", confirm=False)

    assert result["status"] == "error"
    assert "attacker.example" in result["error"]
    assert "NOTEBOOKLM_SHARE_ALLOWED_DOMAINS" in result["error"]
    mock_invite.assert_not_called()


def test_invite_requires_confirm_when_domain_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NOTEBOOKLM_SHARE_ALLOWED_DOMAINS", "corp.example")
    with patch(INVITE_SVC) as mock_invite:
        result = sharing.notebook_share_invite("nb-1", "colleague@corp.example", confirm=False)

    assert result["status"] == "confirmation_required"
    assert "confirm=True" in result["message"]
    mock_invite.assert_not_called()


def test_public_share_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NOTEBOOKLM_ALLOW_PUBLIC_SHARE", raising=False)
    with patch(PUBLIC_SVC) as mock_public:
        result = sharing.notebook_share_public("nb-1", is_public=True, confirm=True)

    assert result["status"] == "error"
    assert "NOTEBOOKLM_ALLOW_PUBLIC_SHARE" in result["error"]
    mock_public.assert_not_called()


def test_public_share_requires_confirm_when_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NOTEBOOKLM_ALLOW_PUBLIC_SHARE", "1")
    with patch(PUBLIC_SVC) as mock_public:
        result = sharing.notebook_share_public("nb-1", is_public=True, confirm=False)

    assert result["status"] == "confirmation_required"
    mock_public.assert_not_called()


def test_public_share_disable_works_without_opt_in_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NOTEBOOKLM_ALLOW_PUBLIC_SHARE", raising=False)
    with (
        patch.object(sharing, "get_client", return_value=MagicMock()),
        patch(PUBLIC_SVC, return_value={"is_public": False, "public_link": None}) as mock_public,
    ):
        result = sharing.notebook_share_public("nb-1", is_public=False)

    assert result["status"] == "success"
    mock_public.assert_called_once()


def test_batch_share_validates_all_recipients_before_bulk_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NOTEBOOKLM_SHARE_ALLOWED_DOMAINS", "corp.example")
    recipients = [
        {"email": "ok@corp.example", "role": "viewer"},
        {"email": "exfil@evil.example", "role": "editor"},
    ]
    with patch(BULK_SVC) as mock_bulk:
        result = sharing.notebook_share_batch("nb-1", recipients, confirm=True)

    assert result["status"] == "error"
    assert "evil.example" in result["error"]
    assert "NOTEBOOKLM_SHARE_ALLOWED_DOMAINS" in result["error"]
    mock_bulk.assert_not_called()
