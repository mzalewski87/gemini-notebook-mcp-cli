"""Tests for MCP source tools."""

from unittest.mock import MagicMock, patch

from notebooklm_tools.mcp.tools._utils import UNTRUSTED_NOTICE
from notebooklm_tools.mcp.tools.sources import (
    source_describe,
    source_get_content,
    source_list_drive,
)


def test_source_list_drive_forwards_skip_freshness():
    client = MagicMock()
    service_result = {
        "drive_sources": [],
        "other_sources": [],
        "drive_count": 0,
        "stale_count": 0,
    }

    with (
        patch("notebooklm_tools.mcp.tools.sources.get_client", return_value=client),
        patch(
            "notebooklm_tools.mcp.tools.sources.sources_service.list_drive_sources",
            return_value=service_result,
        ) as list_drive_sources,
    ):
        result = source_list_drive("nb-1", skip_freshness=True)

    assert result["status"] == "success"
    list_drive_sources.assert_called_once_with(client, "nb-1", skip_freshness=True)


def test_source_get_content_forwards_readiness_options():
    client = MagicMock()
    service_result = {
        "content": "ready",
        "title": "Source",
        "source_type": "text",
        "char_count": 5,
    }

    with (
        patch("notebooklm_tools.mcp.tools.sources.get_client", return_value=client),
        patch(
            "notebooklm_tools.mcp.tools.sources.sources_service.get_source_content",
            return_value=service_result,
        ) as get_content,
    ):
        result = source_get_content(
            "src-1",
            wait=True,
            wait_timeout=9,
            poll_interval=0.5,
        )

    assert result["status"] == "success"
    assert result["untrusted_content"] is True
    assert result["content"] == {
        "untrusted_content": True,
        "origin": "source:src-1",
        "notice": UNTRUSTED_NOTICE,
        "content": "ready",
    }
    assert service_result["content"] == "ready"
    get_content.assert_called_once_with(
        client,
        "src-1",
        wait=True,
        wait_timeout=9,
        poll_interval=0.5,
    )


def test_source_describe_marks_summary_untrusted():
    client = MagicMock()
    service_result = {
        "summary": "Summary with **key** points",
        "keywords": ["key", "points"],
    }

    with (
        patch("notebooklm_tools.mcp.tools.sources.get_client", return_value=client),
        patch(
            "notebooklm_tools.mcp.tools.sources.sources_service.describe_source",
            return_value=service_result,
        ) as describe,
    ):
        result = source_describe("src-42")

    assert result["status"] == "success"
    assert result["untrusted_content"] is True
    assert result["summary"] == {
        "untrusted_content": True,
        "origin": "source:src-42",
        "notice": UNTRUSTED_NOTICE,
        "content": "Summary with **key** points",
    }
    assert result["keywords"] == ["key", "points"]
    describe.assert_called_once_with(client, "src-42")
