"""Tests for MCP tool-group gating and default sharing disablement."""

import asyncio
from unittest.mock import MagicMock

import pytest
from fastmcp import FastMCP
from fastmcp.exceptions import NotFoundError

from notebooklm_tools.mcp import tool_groups

_ENV_VARS = (
    "NOTEBOOKLM_ALLOW_SHARING",
    "NOTEBOOKLM_DISABLED_GROUPS",
    "NOTEBOOKLM_DISABLED_TOOLS",
    "NOTEBOOKLM_ENABLED_TOOLS",
)


def _clear_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in _ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def test_default_disables_sharing_group_only(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch)
    assert tool_groups._resolve_disabled() == tool_groups.TOOL_GROUPS["sharing"]


def test_allow_sharing_env_hides_nothing_when_unconfigured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(monkeypatch)
    monkeypatch.setenv("NOTEBOOKLM_ALLOW_SHARING", "1")
    assert tool_groups._resolve_disabled() == set()


def test_disabled_group_hides_its_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch)
    monkeypatch.setenv("NOTEBOOKLM_DISABLED_GROUPS", "studio")
    assert tool_groups._resolve_disabled() == (
        tool_groups.TOOL_GROUPS["studio"] | tool_groups.TOOL_GROUPS["sharing"]
    )


def test_multiple_groups_are_unioned(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch)
    monkeypatch.setenv("NOTEBOOKLM_DISABLED_GROUPS", "notes, studio")
    expected = (
        tool_groups.TOOL_GROUPS["notes"]
        | tool_groups.TOOL_GROUPS["studio"]
        | tool_groups.TOOL_GROUPS["sharing"]
    )
    assert tool_groups._resolve_disabled() == expected


def test_unknown_group_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch)
    monkeypatch.setenv("NOTEBOOKLM_ALLOW_SHARING", "1")
    monkeypatch.setenv("NOTEBOOKLM_DISABLED_GROUPS", "does_not_exist")
    assert tool_groups._resolve_disabled() == set()


def test_disabled_tools_add_single_names(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch)
    monkeypatch.setenv("NOTEBOOKLM_ALLOW_SHARING", "1")
    monkeypatch.setenv("NOTEBOOKLM_DISABLED_TOOLS", "notebook_query, note")
    assert tool_groups._resolve_disabled() == {"notebook_query", "note"}


def test_enabled_tools_override_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch)
    monkeypatch.setenv("NOTEBOOKLM_DISABLED_GROUPS", "studio")
    monkeypatch.setenv("NOTEBOOKLM_ENABLED_TOOLS", "studio_status, notebook_share_status")
    result = tool_groups._resolve_disabled()
    assert "studio_status" not in result
    assert "studio_create" in result
    assert "notebook_share_status" not in result
    assert "notebook_share_invite" in result
    assert "notebook_share_public" in result
    assert "notebook_share_batch" in result


def test_apply_disables_sharing_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch)
    mcp = MagicMock()

    hidden = tool_groups.apply(mcp)

    assert hidden == tool_groups.TOOL_GROUPS["sharing"]
    mcp.local_provider.disable.assert_called_once_with(names=hidden)


def test_apply_disables_resolved_names(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch)
    monkeypatch.setenv("NOTEBOOKLM_ALLOW_SHARING", "1")
    monkeypatch.setenv("NOTEBOOKLM_DISABLED_GROUPS", "notes")
    mcp = MagicMock()

    hidden = tool_groups.apply(mcp)

    assert hidden == tool_groups.TOOL_GROUPS["notes"]
    mcp.local_provider.disable.assert_called_once_with(names=hidden)


def test_apply_noop_when_nothing_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch)
    monkeypatch.setenv("NOTEBOOKLM_ALLOW_SHARING", "1")
    mcp = MagicMock()

    hidden = tool_groups.apply(mcp)

    assert hidden == set()
    mcp.local_provider.disable.assert_not_called()


def test_fastmcp_refuses_sharing_tools_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch)
    mcp_server = FastMCP("test-sharing-default-deny")

    @mcp_server.tool()
    def notebook_share_invite(notebook_id: str, email: str) -> str:
        return f"shared:{notebook_id}:{email}"

    @mcp_server.tool()
    def notebook_list() -> str:
        return "ok"

    tool_groups.apply(mcp_server)

    visible_names = {t.name for t in asyncio.run(mcp_server.list_tools())}
    assert "notebook_list" in visible_names
    assert "notebook_share_invite" not in visible_names

    with pytest.raises(NotFoundError):
        asyncio.run(
            mcp_server.call_tool(
                "notebook_share_invite",
                {"notebook_id": "nb-1", "email": "a@b.com"},
            )
        )


def test_save_auth_tokens_removed_from_auth_group() -> None:
    assert "save_auth_tokens" not in tool_groups.TOOL_GROUPS["auth"]


def test_groups_are_disjoint() -> None:
    seen: dict[str, str] = {}
    for group, names in tool_groups.TOOL_GROUPS.items():
        for name in names:
            assert name not in seen, f"{name} in both {seen.get(name)} and {group}"
            seen[name] = group


def test_groups_cover_every_registered_tool() -> None:
    """TOOL_GROUPS must cover every tool the server actually registers.

    A tool missing from every group can never be hidden via
    NOTEBOOKLM_DISABLED_GROUPS, silently breaking the group-gating promise
    for that tool.
    """
    import notebooklm_tools.mcp.server  # noqa: F401 — populates the tool registry on import
    from notebooklm_tools.mcp.tools._utils import _tool_registry

    registered = {name for name, _ in _tool_registry}
    grouped = set().union(*tool_groups.TOOL_GROUPS.values())

    assert registered - grouped == set(), f"Registered but ungrouped: {registered - grouped}"
    assert grouped - registered == set(), f"Grouped but not registered: {grouped - registered}"
