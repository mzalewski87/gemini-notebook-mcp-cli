from unittest.mock import MagicMock, patch

import pytest

from notebooklm_tools.mcp.tools import pipeline as pipeline_tool
from notebooklm_tools.services.errors import ValidationError
from notebooklm_tools.services.pipeline import _execute_step

SVC = "notebooklm_tools.services.pipeline.pipeline_create"
STEPS = [{"action": "notebook_query", "params": {"query": "Summarize"}}]


def test_create_passes_name_description_steps() -> None:
    with patch(SVC, return_value={"name": "mine", "steps_count": 1}) as svc:
        out = pipeline_tool(action="create", pipeline_name="mine", description="d", steps=STEPS)
    svc.assert_called_once_with("mine", "d", STEPS)
    assert out["status"] == "success" and out["name"] == "mine"


def test_create_requires_name_and_steps() -> None:
    assert pipeline_tool(action="create", steps=STEPS)["status"] == "error"
    assert pipeline_tool(action="create", pipeline_name="mine")["status"] == "error"


def test_pipeline_notebook_delete_requires_confirm() -> None:
    client = MagicMock()
    with (
        patch("notebooklm_tools.services.pipeline.notebooks_service") as mock_nb,
        pytest.raises(ValidationError, match="confirm=true"),
    ):
        _execute_step(client, "nb-1", "notebook_delete", {})
    mock_nb.delete_notebook.assert_not_called()


def test_pipeline_notebook_delete_succeeds_with_confirm_true() -> None:
    client = MagicMock()
    with patch("notebooklm_tools.services.pipeline.notebooks_service") as mock_nb:
        mock_nb.delete_notebook.return_value = {"deleted": True}
        out = _execute_step(client, "nb-1", "notebook_delete", {"confirm": True})
    assert out == {"deleted": True}
    mock_nb.delete_notebook.assert_called_once_with(client, "nb-1")
