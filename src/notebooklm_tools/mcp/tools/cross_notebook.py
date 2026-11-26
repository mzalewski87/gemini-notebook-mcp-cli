"""Cross-notebook tools — query across multiple notebooks."""

from typing import Any

from ...services import cross_notebook as cross_notebook_service
from ...services.errors import ServiceError
from ._utils import (
    ResultDict,
    _redact_local_paths,
    error_result,
    get_client,
    logged_tool,
    untrusted,
)


@logged_tool()
def cross_notebook_query(
    query: str,
    notebook_names: str | None = None,
    tags: str | None = None,
    all: bool = False,
) -> ResultDict:
    """Query multiple notebooks and get aggregated answers with per-notebook citations.

    Specify notebooks by name, by tags, or use all=True for all notebooks.

    Args:
        query: Question to ask across notebooks
        notebook_names: Comma-separated notebook names or IDs (e.g. "AI Research, Dev Tools")
        tags: Comma-separated tags to select notebooks (e.g. "ai,mcp")
        all: Query ALL notebooks (use with caution — rate limits apply)
    """
    try:
        client = get_client()

        names_list = None
        if notebook_names:
            names_list = [n.strip() for n in notebook_names.split(",") if n.strip()]

        tags_list = None
        if tags:
            tags_list = [t.strip() for t in tags.split(",") if t.strip()]

        result = cross_notebook_service.cross_notebook_query(
            client=client,
            query_text=query,
            notebook_names=names_list,
            tags=tags_list,
            all_notebooks=all,
        )

        payload: dict[str, Any] = dict(result)
        raw_results = payload.get("results")
        if isinstance(raw_results, list):
            wrapped_results: list[Any] = []
            for item in raw_results:
                if isinstance(item, dict):
                    entry: dict[str, Any] = dict(item)
                    nb_id = entry.get("notebook_id") or "unknown"
                    if entry.get("error") is None:
                        entry["answer"] = untrusted(entry.get("answer", ""), f"notebook:{nb_id}")
                        entry["untrusted_content"] = True
                    elif isinstance(entry.get("error"), str):
                        entry["error"] = _redact_local_paths(entry["error"])
                    wrapped_results.append(entry)
                else:
                    wrapped_results.append(item)
            payload["results"] = wrapped_results
        if "answer" in payload:
            payload["answer"] = untrusted(payload["answer"], "cross_notebook_query")

        return {"status": "success", "untrusted_content": True, **payload}
    except ServiceError as e:
        return error_result(e.user_message, hint=e.hint)
    except Exception as e:
        return error_result(str(e))
