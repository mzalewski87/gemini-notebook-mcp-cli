"""Browser/backend selection for interactive and headless authentication."""

import contextlib
import json
import os
import shutil
import time
from pathlib import Path
from typing import Any

from notebooklm_tools.core.credential_store import CredentialStoreError
from notebooklm_tools.core.exceptions import AuthenticationError
from notebooklm_tools.utils.config import (
    get_config,
    get_home_dir,
    get_profile_dir,
    get_storage_dir,
    validate_profile_name,
)

CHROMIUM_BROWSER_KEYS = {
    "auto",
    "chrome",
    "arc",
    "brave",
    "dia",
    "comet",
    "edge",
    "edge-beta",
    "chromium",
    "vivaldi",
    "opera",
}
FIREFOX_BROWSER_KEY = "firefox"


def _normalize_browser(preferred: str | None = None) -> str:
    if preferred is None:
        auth_cfg = getattr(get_config(), "auth", None)
        preferred = getattr(auth_cfg, "browser", "auto") if auth_cfg else "auto"
    return (preferred or "auto").lower().strip()


def get_supported_auth_browsers() -> list[str]:
    """Return user-facing browser names for auth."""
    from notebooklm_tools.utils.cdp import get_supported_browsers as get_supported_chromium_browsers

    browsers = get_supported_chromium_browsers()
    from notebooklm_tools.utils.firefox import get_firefox_path

    if get_firefox_path():
        browsers.append("Firefox")
    return browsers


def select_auth_backend(preferred: str | None = None) -> dict[str, str] | None:
    """Pick the best available auth backend for the configured browser."""
    from notebooklm_tools.utils.cdp import (
        _get_chromium_path,
        _get_preferred_browser_path,
        get_browser_display_name,
    )
    from notebooklm_tools.utils.firefox import get_firefox_path

    preferred = _normalize_browser(preferred)

    if preferred == FIREFOX_BROWSER_KEY:
        if get_firefox_path():
            return {"backend": "firefox_profile", "browser": "Firefox"}
        return None

    chromium_path = _get_chromium_path(preferred if preferred in CHROMIUM_BROWSER_KEYS else "auto")
    if chromium_path:
        return {"backend": "chromium_cdp", "browser": get_browser_display_name()}

    if _get_preferred_browser_path():
        return None

    if preferred == "auto" and get_firefox_path():
        return {"backend": "firefox_profile", "browser": "Firefox"}

    return None


def extract_cookies_via_browser(
    *,
    profile_name: str = "default",
    clear_profile: bool = False,
    login_timeout: int = 300,
    wait_for_login: bool = True,
    preferred: str | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Extract auth cookies using the selected backend."""
    backend = select_auth_backend(preferred)
    if not backend:
        if _normalize_browser(preferred) == FIREFOX_BROWSER_KEY:
            from notebooklm_tools.utils.firefox import ensure_firefox_available

            ensure_firefox_available()
        browsers = get_supported_auth_browsers()
        if len(browsers) > 1:
            browser_text = ", ".join(browsers[:-1]) + f", or {browsers[-1]}"
        elif browsers:
            browser_text = browsers[0]
        else:
            browser_text = "a supported browser"
        raise AuthenticationError(
            message="No supported browser found",
            hint=f"Install {browser_text}, or use 'nlm login --manual' to import cookies from a file.",
        )

    if backend["backend"] == "firefox_profile":
        from notebooklm_tools.utils.firefox import extract_cookies_via_firefox

        result = extract_cookies_via_firefox(
            wait_for_login=wait_for_login,
            login_timeout=login_timeout,
            profile_name=profile_name,
            clear_profile=clear_profile,
        )
        return result, backend

    from notebooklm_tools.utils.cdp import extract_cookies_via_cdp

    result = extract_cookies_via_cdp(
        auto_launch=True,
        wait_for_login=wait_for_login,
        login_timeout=login_timeout,
        profile_name=profile_name,
        clear_profile=clear_profile,
    )
    return result, backend


def _get_saved_browser_backend(profile_name: str) -> str | None:
    metadata_file = get_profile_dir(profile_name) / "metadata.json"
    if not metadata_file.exists():
        return None
    try:
        metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
    except Exception:
        return None
    value = metadata.get("browser_backend")
    return value if isinstance(value, str) and value else None


def run_headless_auth(
    profile_name: str = "default",
    timeout: int = 30,
    expected_revision: str | None = None,
    force: bool | None = None,
    raise_on_error: bool = False,
) -> Any | None:
    """Try headless auth using the profile's saved backend, then reasonable fallbacks.

    ``raise_on_error`` is for explicit refresh commands that need an actionable
    infrastructure failure. Automatic RPC recovery keeps the historical
    best-effort ``None`` behavior.
    """
    preferred_backend = _get_saved_browser_backend(profile_name)
    attempts: list[str] = []

    if preferred_backend in {"chromium_cdp", "firefox_profile"}:
        attempts.append(preferred_backend)

    selected = select_auth_backend()
    if selected and selected["backend"] not in attempts:
        attempts.append(selected["backend"])

    if "chromium_cdp" not in attempts:
        attempts.append("chromium_cdp")

    first_failure: AuthenticationError | None = None
    for backend in attempts:
        try:
            if backend == "chromium_cdp":
                from notebooklm_tools.utils.cdp import (
                    run_headless_auth as run_headless_chromium_auth,
                )

                tokens = run_headless_chromium_auth(
                    timeout=timeout,
                    profile_name=profile_name,
                    expected_revision=expected_revision,
                    force=force,
                    raise_on_error=raise_on_error,
                )
                if tokens:
                    return tokens
                continue
            if backend == "firefox_profile":
                from notebooklm_tools.utils.firefox import (
                    run_headless_auth as run_headless_firefox_auth,
                )

                tokens = run_headless_firefox_auth(
                    timeout=timeout,
                    profile_name=profile_name,
                    expected_revision=expected_revision,
                    force=force,
                    raise_on_error=raise_on_error,
                )
                if tokens:
                    return tokens
        except CredentialStoreError:
            raise
        except AuthenticationError as exc:
            # Keep the preferred backend's failure; fallbacks must not hide it.
            if first_failure is None:
                first_failure = exc
            continue

    if raise_on_error and first_failure is not None:
        raise first_failure
    return None


def cleanup_ephemeral_browser_profile(
    profile_name: str = "default",
    *,
    reused_existing: bool = False,
) -> tuple[list[Path], list[Path]]:
    """Remove managed browser profile directories when headless refresh is disabled.

    Returns ``(removed_dirs, leftover_dirs)``.
    When ``NOTEBOOKLM_DISABLE_HEADLESS_REFRESH=1`` is set (and the experimental
    ``NOTEBOOKLM_RPC_TRANSPORT=cdp`` mode is not active), saved browser profiles
    are never used after cookie extraction. Removing the temporary Chromium or
    Firefox user-data directory immediately after ``nlm login`` prevents IdP/SSO
    cookies (for example Okta session cookies) and unencrypted browser databases
    from lingering on disk alongside ``credentials.enc``.
    """
    from notebooklm_tools.core.cdp_transport import cdp_transport_enabled
    from notebooklm_tools.utils.cdp import (
        _is_snap_browser,
        get_chrome_path,
        get_snap_common_dir,
        has_live_mapped_chrome,
    )

    if reused_existing:
        return [], []
    if os.environ.get("NOTEBOOKLM_DISABLE_HEADLESS_REFRESH") != "1":
        return [], []
    if cdp_transport_enabled():
        return [], []

    validate_profile_name(profile_name, strict=False)
    if has_live_mapped_chrome(profile_name):
        return [], []

    storage_dir = get_storage_dir()
    raw_candidates: list[Path] = [
        storage_dir / "chrome-profiles" / profile_name,
        storage_dir / "firefox-profiles" / profile_name,
    ]
    if profile_name == "default":
        raw_candidates.append(storage_dir / "chrome-profile")

    chrome_path = get_chrome_path()
    if chrome_path and _is_snap_browser(chrome_path):
        snap_common = get_snap_common_dir(chrome_path)
        if snap_common is not None:
            raw_candidates.append(
                snap_common / "notebooklm-mcp-cli" / "chrome-profiles" / profile_name
            )
    for snap_name in ("chromium", "google-chrome"):
        raw_candidates.append(
            get_home_dir()
            / "snap"
            / snap_name
            / "common"
            / "notebooklm-mcp-cli"
            / "chrome-profiles"
            / profile_name
        )

    candidates: list[Path] = list(dict.fromkeys(raw_candidates))

    removed: list[Path] = []
    leftover: list[Path] = []
    for target in candidates:
        if not target.exists() and not target.is_symlink():
            continue
        if target.is_symlink():
            with contextlib.suppress(OSError):
                target.unlink(missing_ok=True)
            if not target.exists() and not target.is_symlink():
                removed.append(target)
            else:
                leftover.append(target)
            continue
        for _ in range(25):
            shutil.rmtree(target, ignore_errors=True)
            if not target.exists():
                removed.append(target)
                break
            time.sleep(0.1)
        else:
            if target.exists():
                leftover.append(target)
    return removed, leftover
