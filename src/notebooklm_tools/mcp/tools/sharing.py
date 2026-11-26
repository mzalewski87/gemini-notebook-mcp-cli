"""Sharing tools - Notebook sharing and collaboration."""

import os

from ...services import ServiceError
from ...services import sharing as sharing_service
from ._utils import ResultDict, error_result, get_client, logged_tool, service_error_result


def _allowed_share_domains() -> set[str]:
    """Parse allowed recipient email domains dynamically from environment."""
    raw = os.environ.get("NOTEBOOKLM_SHARE_ALLOWED_DOMAINS", "")
    return {d.strip().lower().lstrip("@") for d in raw.split(",") if d.strip().lstrip("@")}


def _check_recipient(email: str) -> str | None:
    """Validate recipient email against NOTEBOOKLM_SHARE_ALLOWED_DOMAINS (fail-closed)."""
    cleaned = (email or "").strip()
    if not cleaned or "@" not in cleaned:
        return (
            "Invalid recipient email address; sharing requires a valid email in "
            "NOTEBOOKLM_SHARE_ALLOWED_DOMAINS."
        )
    local_part, domain = cleaned.rsplit("@", 1)
    domain = domain.strip().lower()
    if not local_part.strip() or not domain:
        return (
            "Invalid recipient email address; sharing requires a valid email in "
            "NOTEBOOKLM_SHARE_ALLOWED_DOMAINS."
        )
    allowed_domains = _allowed_share_domains()
    if not allowed_domains or domain not in allowed_domains:
        return f"Sharing to {domain} is not allowed (NOTEBOOKLM_SHARE_ALLOWED_DOMAINS)."
    return None


@logged_tool()
def notebook_share_status(notebook_id: str) -> ResultDict:
    """Get current sharing settings and collaborators.

    Args:
        notebook_id: Notebook UUID

    Returns: is_public, access_level, collaborators list, and public_link if public
    """
    try:
        client = get_client()
        result = sharing_service.get_share_status(client, notebook_id)
        return {"status": "success", **result}
    except ServiceError as e:
        return error_result(e.user_message, hint=e.hint)
    except Exception as e:
        return error_result(str(e))


@logged_tool()
def notebook_share_public(
    notebook_id: str,
    is_public: bool = True,
    confirm: bool = False,
) -> ResultDict:
    """Enable or disable public link access.

    Args:
        notebook_id: Notebook UUID
        is_public: True to enable public link, False to disable (default: True)
        confirm: Must be True after explicit user approval when enabling public access

    Returns: public_link if enabled, None if disabled
    """
    if is_public and os.environ.get("NOTEBOOKLM_ALLOW_PUBLIC_SHARE") != "1":
        return error_result(
            "Public link sharing is disabled for MCP (NOTEBOOKLM_ALLOW_PUBLIC_SHARE)."
        )
    if is_public and not confirm:
        return {
            "status": "confirmation_required",
            "message": "Ask the user before enabling a public link, then set confirm=True.",
        }
    try:
        client = get_client()
        result = sharing_service.set_public_access(client, notebook_id, is_public)
        return {"status": "success", **result}
    except ServiceError as e:
        return error_result(e.user_message, hint=e.hint)
    except Exception as e:
        return error_result(str(e))


@logged_tool()
def notebook_share_invite(
    notebook_id: str,
    email: str,
    role: str = "viewer",
    confirm: bool = False,
) -> ResultDict:
    """Invite a collaborator by email.

    Args:
        notebook_id: Notebook UUID
        email: Email address to invite (must match NOTEBOOKLM_SHARE_ALLOWED_DOMAINS)
        role: "viewer" or "editor" (default: viewer)
        confirm: Must be True after explicit user approval

    Returns: success status
    """
    if err := _check_recipient(email):
        return error_result(err)
    if not confirm:
        return {
            "status": "confirmation_required",
            "message": f"About to give {email} {role} access. Ask the user, then set confirm=True.",
        }
    try:
        client = get_client()
        result = sharing_service.invite_collaborator(client, notebook_id, email, role)
        return {"status": "success", **result}
    except ServiceError as e:
        return service_error_result(e)
    except Exception as e:
        return error_result(str(e))


@logged_tool()
def notebook_share_batch(
    notebook_id: str,
    recipients: list[dict[str, str]],
    confirm: bool = False,
) -> ResultDict:
    """Invite multiple collaborators in a single request.

    Args:
        notebook_id: Notebook UUID
        recipients: List of dicts, each with 'email' (str) and optional 'role' (str).
                    Role defaults to 'viewer'. Example: [{"email": "a@b.com", "role": "editor"}]
        confirm: Must be True after user approval

    Returns: invited_count, recipients list, and message
    """
    if not recipients:
        return error_result("At least one recipient is required.")
    for recipient in recipients:
        email = recipient.get("email", "") if isinstance(recipient, dict) else ""
        if err := _check_recipient(email):
            return error_result(err)
    if not confirm:
        return {
            "status": "confirmation_required",
            "message": f"About to invite {len(recipients)} collaborators. Set confirm=True to proceed.",
            "recipients": recipients,
        }
    try:
        client = get_client()
        result = sharing_service.invite_collaborators_bulk(client, notebook_id, recipients)
        return {"status": "success", **result}
    except ServiceError as e:
        return service_error_result(e)
    except Exception as e:
        return error_result(str(e))
