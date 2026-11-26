"""Group-based gating of MCP tools (with sharing disabled by default).

The server registers 54 tools across domain groups. High-risk egress groups
such as ``sharing`` are disabled by default unless ``NOTEBOOKLM_ALLOW_SHARING=1``
is set. Clients can further hide or selectively enable groups or individual
tools through environment variables without editing code.

Resolution order (later wins for a given tool):
  0. Default deny: ``sharing`` group is disabled unless ``NOTEBOOKLM_ALLOW_SHARING=1``.
  1. env NOTEBOOKLM_DISABLED_GROUPS (comma-separated group names) hides whole
     groups.
  2. env NOTEBOOKLM_DISABLED_TOOLS (comma-separated tool names) hides single
     tools.
  3. env NOTEBOOKLM_ENABLED_TOOLS (comma-separated tool names) re-enables single
     tools, overriding the defaults and disables above.

apply(mcp) is called once from server._register_tools() after all tools are
registered. It uses FastMCP's visibility transform
(mcp.local_provider.disable(names=...)), which hides tools from list_tools()
and refuses direct calls via call_tool() with NotFoundError.
"""

from __future__ import annotations

import os
from typing import Any

# Read/manage split so a query-first client can hide mutating tools while
# keeping the read + chat core. Each tool name appears in exactly one group;
# together the groups cover every registered tool.
TOOL_GROUPS: dict[str, set[str]] = {
    "notebooks_read": {
        "notebook_list",
        "notebook_get",
        "notebook_describe",
    },
    "notebooks_manage": {
        "notebook_create",
        "notebook_rename",
        "notebook_delete",
    },
    "sources_read": {
        "source_search",
        "source_list_drive",
        "source_describe",
        "source_get_content",
    },
    "sources_manage": {
        "source_add",
        "source_rename",
        "source_delete",
        "source_sync_drive",
    },
    "chat": {
        "notebook_query",
        "chat_configure",
        "notebook_query_start",
        "notebook_query_status",
        "chat_list",
        "chat_get",
        "chat_export",
        "chat_delete",
    },
    "query_multi": {
        "cross_notebook_query",
    },
    "organization": {
        "label",
        "tag",
        "collection_list",
        "collection_create",
        "collection_edit",
        "collection_set_emoji",
        "collection_delete",
    },
    "automation": {
        "batch",
        "pipeline",
    },
    "notes": {
        "note",
        "chat_save_to_note",
    },
    "aliases": {
        "alias",
    },
    "auth": {
        "refresh_auth",
        "profile",
    },
    "server": {
        "server_info",
    },
    "usage": {
        "usage_get",
    },
    "sharing": {
        "notebook_share_status",
        "notebook_share_public",
        "notebook_share_invite",
        "notebook_share_batch",
    },
    "research": {
        "research_start",
        "research_status",
        "research_import",
    },
    "studio": {
        "studio_create",
        "studio_status",
        "studio_delete",
        "studio_revise",
        "report",
        "download_artifact",
        "download_all_artifacts",
        "export_artifact",
    },
}


def _env_names(var: str) -> set[str]:
    raw = os.environ.get(var, "")
    return {part.strip() for part in raw.split(",") if part.strip()}


def _resolve_disabled() -> set[str]:
    """Compute the final set of tool names to disable.

    The ``sharing`` group is disabled by default unless
    ``NOTEBOOKLM_ALLOW_SHARING=1`` is set.
    """
    names: set[str] = set()
    if os.environ.get("NOTEBOOKLM_ALLOW_SHARING") != "1":
        names |= TOOL_GROUPS.get("sharing", set())

    for group in _env_names("NOTEBOOKLM_DISABLED_GROUPS"):
        names |= TOOL_GROUPS.get(group, set())

    names |= _env_names("NOTEBOOKLM_DISABLED_TOOLS")
    names -= _env_names("NOTEBOOKLM_ENABLED_TOOLS")
    return names


def apply(mcp: Any) -> set[str]:
    """Hide the resolved set of tools on the given FastMCP instance.

    Returns the set of hidden tool names (empty if nothing was hidden).
    """
    names = _resolve_disabled()
    if names:
        mcp.local_provider.disable(names=names)
    return names
