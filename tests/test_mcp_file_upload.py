"""Tests for MCP file upload functionality and fail-closed directory confinement."""

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest


class TestMCPSourceAddFile:
    """Test file upload via the consolidated source_add MCP tool."""

    def test_source_add_file_exists(self) -> None:
        """Test that source_add tool with file type is available."""
        from notebooklm_tools.mcp.tools import sources

        assert hasattr(sources, "source_add")

    def test_source_add_file_calls_client(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Test that source_add file type calls client.add_file when inside allowed dir."""
        from notebooklm_tools.mcp.tools import _utils, sources

        monkeypatch.setenv("NOTEBOOKLM_ALLOWED_FILE_DIRS", str(tmp_path))
        temp_file = tmp_path / "test.txt"
        temp_file.write_text("Test content", encoding="utf-8")
        temp_path = str(temp_file)

        mock_client = MagicMock()
        mock_client.add_file.return_value = {"id": "test-source-id", "title": "test.txt"}

        _utils.reset_client()
        with patch("notebooklm_tools.mcp.tools.sources.get_client", return_value=mock_client):
            result = sources.source_add(
                notebook_id="test-notebook-123", source_type="file", file_path=temp_path
            )

        mock_client.add_file.assert_called_once_with(
            "test-notebook-123", temp_path, wait=False, wait_timeout=120.0
        )

        assert result["status"] == "success"
        assert result["source_id"] == "test-source-id"
        assert result["source_type"] == "file"

    def test_source_add_file_fails_closed_when_outside_default_upload_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Unconfigured NOTEBOOKLM_ALLOWED_FILE_DIRS confines uploads to NOTEBOOKLM_UPLOAD_DIR."""
        from notebooklm_tools.mcp.tools import sources

        monkeypatch.delenv("NOTEBOOKLM_ALLOWED_FILE_DIRS", raising=False)
        monkeypatch.setenv("NOTEBOOKLM_UPLOAD_DIR", str(tmp_path / "uploads"))

        outside_file = tmp_path / "outside.txt"
        outside_file.write_text("sensitive", encoding="utf-8")

        mock_client = MagicMock()
        with patch("notebooklm_tools.mcp.tools.sources.get_client", return_value=mock_client):
            result = sources.source_add(
                notebook_id="test-notebook-123",
                source_type="file",
                file_path=str(outside_file),
            )

        assert result["status"] == "error"
        assert "outside allowed directories" in result["error"]
        assert "NOTEBOOKLM_ALLOWED_FILE_DIRS" in result["error"]
        mock_client.add_file.assert_not_called()

    def test_source_add_file_accepts_default_upload_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Files placed inside NOTEBOOKLM_UPLOAD_DIR succeed when allowlist env is unset."""
        from notebooklm_tools.mcp.tools import sources

        monkeypatch.delenv("NOTEBOOKLM_ALLOWED_FILE_DIRS", raising=False)
        upload_dir = tmp_path / "uploads"
        upload_dir.mkdir()
        monkeypatch.setenv("NOTEBOOKLM_UPLOAD_DIR", str(upload_dir))

        inside_file = upload_dir / "allowed.txt"
        inside_file.write_text("ok", encoding="utf-8")

        mock_client = MagicMock()
        mock_client.add_file.return_value = {"id": "src-1", "title": "allowed.txt"}
        with patch("notebooklm_tools.mcp.tools.sources.get_client", return_value=mock_client):
            result = sources.source_add(
                notebook_id="test-notebook-123",
                source_type="file",
                file_path=str(inside_file),
            )

        assert result["status"] == "success"
        assert result["source_id"] == "src-1"

    def test_source_add_file_requires_path(self) -> None:
        """Test that file_path is required for source_type=file."""
        from notebooklm_tools.mcp.tools import sources

        with patch("notebooklm_tools.mcp.tools.sources.get_client", return_value=MagicMock()):
            result = sources.source_add(
                notebook_id="test-notebook",
                source_type="file",
            )

        assert result["status"] == "error"
        assert "file_path is required" in result["error"]

    def test_source_add_file_returns_server_path_and_reason(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """File failures identify the server-side path that could not be read."""
        from notebooklm_tools.mcp.tools import sources

        monkeypatch.setenv("NOTEBOOKLM_ALLOWED_FILE_DIRS", str(tmp_path))
        requested_path = tmp_path / "missing.pdf"
        resolved_path = requested_path.resolve()
        mock_client = MagicMock()
        mock_client.add_file.side_effect = FileNotFoundError(f"File not found: {resolved_path}")

        with patch(
            "notebooklm_tools.mcp.tools.sources.get_client",
            return_value=mock_client,
        ):
            result = sources.source_add(
                notebook_id="test-notebook",
                source_type="file",
                file_path=str(requested_path),
            )

        assert result["status"] == "error"
        assert result["error"].startswith("Could not add file source: File not found:")
        assert "missing.pdf" in result["error"]
        assert "machine running nlm or the MCP server" in result["hint"]
        assert "missing.pdf" in result["hint"]
