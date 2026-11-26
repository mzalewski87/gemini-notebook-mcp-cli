"""Security regression suite for Wave 2B MCP tools, server, upload, and pipeline hardening."""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml  # type: ignore[import-untyped]
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier

from notebooklm_tools.mcp import server as mcp_server_mod
from notebooklm_tools.mcp import tool_groups
from notebooklm_tools.mcp.tools import server as server_tool_mod
from notebooklm_tools.mcp.tools import sharing as sharing_mod
from notebooklm_tools.services import sources as sources_service
from notebooklm_tools.services.errors import ValidationError
from notebooklm_tools.services.pipeline import _execute_step, pipeline_run


class TestMedium1SharingHardening:
    """MEDIUM 1: sharing group disabled by default + domain allowlist + confirmation."""

    def test_sharing_disabled_by_default_and_reenabled_with_env(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for var in (
            "NOTEBOOKLM_ALLOW_SHARING",
            "NOTEBOOKLM_DISABLED_GROUPS",
            "NOTEBOOKLM_DISABLED_TOOLS",
            "NOTEBOOKLM_ENABLED_TOOLS",
        ):
            monkeypatch.delenv(var, raising=False)

        disabled_default = tool_groups._resolve_disabled()
        assert tool_groups.TOOL_GROUPS["sharing"] <= disabled_default

        monkeypatch.setenv("NOTEBOOKLM_ALLOW_SHARING", "1")
        assert tool_groups.TOOL_GROUPS["sharing"].isdisjoint(tool_groups._resolve_disabled())

    def test_check_recipient_rejects_empty_malformed_and_unlisted_domains(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("NOTEBOOKLM_SHARE_ALLOWED_DOMAINS", raising=False)
        assert sharing_mod._check_recipient("alice@corp.example") is not None

        monkeypatch.setenv("NOTEBOOKLM_SHARE_ALLOWED_DOMAINS", "corp.example, partner.org")
        assert sharing_mod._check_recipient("") is not None
        assert sharing_mod._check_recipient("not-an-email") is not None
        assert sharing_mod._check_recipient("@corp.example") is not None
        assert sharing_mod._check_recipient("alice@") is not None
        err = sharing_mod._check_recipient("attacker@evil.example")
        assert err is not None and "NOTEBOOKLM_SHARE_ALLOWED_DOMAINS" in err

        assert sharing_mod._check_recipient("Alice@CORP.EXAMPLE") is None
        assert sharing_mod._check_recipient("bob@partner.org") is None

    def test_share_invite_enforces_domain_then_confirm(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("NOTEBOOKLM_SHARE_ALLOWED_DOMAINS", "corp.example")
        mock_client = MagicMock()
        with (
            patch.object(sharing_mod, "get_client", return_value=mock_client),
            patch(
                "notebooklm_tools.mcp.tools.sharing.sharing_service.invite_collaborator",
                return_value={"invited": "alice@corp.example", "role": "viewer"},
            ) as mock_invite,
        ):
            unconfirmed = sharing_mod.notebook_share_invite(
                "nb-1", "alice@corp.example", role="viewer", confirm=False
            )
            assert unconfirmed["status"] == "confirmation_required"
            mock_invite.assert_not_called()

            confirmed = sharing_mod.notebook_share_invite(
                "nb-1", "alice@corp.example", role="viewer", confirm=True
            )
            assert confirmed["status"] == "success"
            mock_invite.assert_called_once_with(mock_client, "nb-1", "alice@corp.example", "viewer")

    def test_share_batch_rejects_missing_email_and_requires_confirm(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("NOTEBOOKLM_SHARE_ALLOWED_DOMAINS", "corp.example")
        with patch(
            "notebooklm_tools.mcp.tools.sharing.sharing_service.invite_collaborators_bulk"
        ) as mock_bulk:
            empty_res = sharing_mod.notebook_share_batch("nb-1", [], confirm=True)
            assert empty_res["status"] == "error"

            missing_email_res = sharing_mod.notebook_share_batch(
                "nb-1", [{"role": "viewer"}], confirm=True
            )
            assert missing_email_res["status"] == "error"
            assert "NOTEBOOKLM_SHARE_ALLOWED_DOMAINS" in missing_email_res["error"]

            unconfirmed = sharing_mod.notebook_share_batch(
                "nb-1", [{"email": "ok@corp.example", "role": "viewer"}], confirm=False
            )
            assert unconfirmed["status"] == "confirmation_required"
            mock_bulk.assert_not_called()


class TestMedium2UploadConfinement:
    """MEDIUM 2: fail-closed local upload path confinement."""

    def test_default_upload_root_uses_documents_gemini_notebook_uploads(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("NOTEBOOKLM_UPLOAD_DIR", raising=False)
        root = sources_service._default_upload_root()
        expected = (Path("~/Documents/gemini-notebook-uploads").expanduser()).resolve()
        assert root == expected

    def test_path_traversal_outside_allowed_dir_is_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        allowed = tmp_path / "uploads"
        allowed.mkdir()
        secret = tmp_path / "secret.txt"
        secret.write_text("top-secret", encoding="utf-8")

        monkeypatch.setenv("NOTEBOOKLM_ALLOWED_FILE_DIRS", str(allowed))
        traversal = str(allowed / ".." / "secret.txt")

        with pytest.raises(ValidationError, match="NOTEBOOKLM_ALLOWED_FILE_DIRS"):
            sources_service._validate_file_path_allowlist(traversal)

    def test_symlink_pointing_outside_upload_dir_is_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        allowed = tmp_path / "uploads"
        allowed.mkdir()
        outside = tmp_path / "outside.pdf"
        outside.write_bytes(b"%PDF-1.4")

        monkeypatch.delenv("NOTEBOOKLM_ALLOWED_FILE_DIRS", raising=False)
        monkeypatch.setenv("NOTEBOOKLM_UPLOAD_DIR", str(allowed))

        link_path = allowed / "innocent.pdf"
        try:
            link_path.symlink_to(outside)
        except OSError:
            # Windows without Developer Mode lacks SeCreateSymbolicLinkPrivilege;
            # verify symlink-following logic via Path.resolve behavior directly.
            orig_resolve = Path.resolve

            def fake_resolve(self: Path, strict: bool = False) -> Path:
                if self == link_path:
                    return orig_resolve(outside, strict=strict)
                return orig_resolve(self, strict=strict)

            with (
                patch.object(Path, "resolve", fake_resolve),
                pytest.raises(ValidationError, match="NOTEBOOKLM_ALLOWED_FILE_DIRS"),
            ):
                sources_service._validate_file_path_allowlist(str(link_path))
            return

        with pytest.raises(ValidationError, match="NOTEBOOKLM_ALLOWED_FILE_DIRS"):
            sources_service._validate_file_path_allowlist(str(link_path))

    def test_multiple_allowed_dirs_via_pathsep(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dir_a = tmp_path / "a"
        dir_b = tmp_path / "b"
        dir_a.mkdir()
        dir_b.mkdir()
        target = dir_b / "doc.md"
        target.write_text("# ok", encoding="utf-8")

        monkeypatch.setenv(
            "NOTEBOOKLM_ALLOWED_FILE_DIRS", os.pathsep.join([str(dir_a), str(dir_b)])
        )
        sources_service._validate_file_path_allowlist(str(target))


class TestLow1PipelineDeleteConfirm:
    """LOW 1: pipeline notebook_delete requires confirm=true."""

    def test_pipeline_run_blocks_unconfirmed_delete_and_allows_confirmed(
        self, tmp_path: Path
    ) -> None:
        pipelines_root = tmp_path / "pipelines"
        pipelines_root.mkdir(parents=True)

        (pipelines_root / "unconfirmed-del.yaml").write_text(
            yaml.dump(
                {
                    "name": "unconfirmed-del",
                    "steps": [{"action": "notebook_delete", "params": {}}],
                }
            ),
            encoding="utf-8",
        )
        (pipelines_root / "confirmed-del.yaml").write_text(
            yaml.dump(
                {
                    "name": "confirmed-del",
                    "steps": [{"action": "notebook_delete", "params": {"confirm": True}}],
                }
            ),
            encoding="utf-8",
        )

        mock_client = MagicMock()
        with (
            patch("notebooklm_tools.services.pipeline.get_storage_dir", return_value=tmp_path),
            patch("notebooklm_tools.services.pipeline.notebooks_service") as mock_nb,
        ):
            mock_nb.delete_notebook.return_value = {"deleted": True}

            failed_res = pipeline_run(mock_client, "nb-1", "unconfirmed-del")
            assert failed_res["failed"] == 1
            assert "confirm=true" in (failed_res["steps"][0]["error"] or "")
            mock_nb.delete_notebook.assert_not_called()

            ok_res = pipeline_run(mock_client, "nb-1", "confirmed-del")
            assert ok_res["succeeded"] == 1
            mock_nb.delete_notebook.assert_called_once_with(mock_client, "nb-1")

    def test_execute_step_rejects_string_false_confirm(self) -> None:
        mock_client = MagicMock()
        with pytest.raises(ValidationError, match="confirm=true"):
            _execute_step(mock_client, "nb-1", "notebook_delete", {"confirm": "false"})


class TestMedium4AndLow2ServerSecurity:
    """MEDIUM 4 server instructions & LOW 2 HTTP/SSE StaticTokenVerifier auth."""

    def test_server_instructions_remove_save_auth_tokens_and_warn_untrusted(self) -> None:
        instructions = mcp_server_mod.mcp.instructions or ""
        assert "save_auth_tokens" not in instructions
        assert "**Untrusted Content:**" in instructions
        assert "untrusted_content=True" in instructions
        assert "nlm login" in instructions

    @pytest.mark.parametrize("transport", ["http", "sse"])
    def test_http_and_sse_refuse_startup_without_mcp_token(
        self,
        transport: str,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.delenv("NOTEBOOKLM_MCP_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["notebooklm-mcp", "--transport", transport])
        monkeypatch.setattr(mcp_server_mod, "start_mcp_background_probe", lambda: None)

        with patch.object(mcp_server_mod.mcp, "run") as mock_run:
            with pytest.raises(SystemExit) as exc_info:
                mcp_server_mod.main()
            mock_run.assert_not_called()

        assert exc_info.value.code == 1
        err = capsys.readouterr().err
        assert "NOTEBOOKLM_MCP_TOKEN" in err

    def test_http_configures_static_token_verifier_when_token_set(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        secret_token = "s3cr3t-bearer-token-value-12345"
        monkeypatch.setenv("NOTEBOOKLM_MCP_TOKEN", secret_token)
        monkeypatch.setattr(sys, "argv", ["notebooklm-mcp", "--transport", "http"])
        monkeypatch.setattr(mcp_server_mod, "start_mcp_background_probe", lambda: None)
        monkeypatch.setattr(mcp_server_mod.mcp, "auth", mcp_server_mod.mcp.auth)

        with patch.object(mcp_server_mod.mcp, "run") as mock_run:
            mcp_server_mod.main()

        mock_run.assert_called_once()
        assert isinstance(mcp_server_mod.mcp.auth, StaticTokenVerifier)

        valid = asyncio.run(mcp_server_mod.mcp.auth.verify_token(secret_token))
        assert valid is not None
        assert valid.client_id == "local"

        invalid = asyncio.run(mcp_server_mod.mcp.auth.verify_token("wrong-token"))
        assert invalid is None

    def test_http_external_bind_refused_without_allow_external_bind(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("NOTEBOOKLM_MCP_TOKEN", "s3cr3t-bearer-token-value-12345")
        monkeypatch.delenv("NOTEBOOKLM_ALLOW_EXTERNAL_BIND", raising=False)
        monkeypatch.setattr(
            sys, "argv", ["notebooklm-mcp", "--transport", "http", "--host", "0.0.0.0"]
        )
        monkeypatch.setattr(mcp_server_mod, "start_mcp_background_probe", lambda: None)

        with patch.object(mcp_server_mod.mcp, "run") as mock_run:
            with pytest.raises(SystemExit) as exc_info:
                mcp_server_mod.main()
            mock_run.assert_not_called()

        assert exc_info.value.code == 1
        assert "Refusing to bind to non-loopback" in capsys.readouterr().err


class TestChecklist24NoPyPIBeaconByDefault:
    """Checklist 2.4: server_info makes no PyPI network calls unless NOTEBOOKLM_CHECK_UPDATES=1."""

    def test_server_info_skips_pypi_by_default(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("NOTEBOOKLM_CHECK_UPDATES", raising=False)
        monkeypatch.setattr(server_tool_mod, "_version_cache", None)
        monkeypatch.setattr(server_tool_mod, "_check_auth_status", lambda: "configured")
        monkeypatch.setattr(server_tool_mod, "_check_storage_warning", lambda: None)
        monkeypatch.setattr(server_tool_mod, "_profile_summary", lambda: {})

        def forbid_network(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("Unexpected network call to pypi.org")

        monkeypatch.setattr(
            "notebooklm_tools.mcp.tools.server.urllib.request.urlopen", forbid_network
        )

        info = server_tool_mod.server_info()
        assert info["status"] == "success"
        assert info["latest_version"] is None
        assert info["update_available"] is False
