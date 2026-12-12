"""Shared web helpers for targets that talk JSON over HTTP."""

import json
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from promptshield.targets.base import TargetError

MAX_RESPONSE_BYTES = 1_000_000


def host_label(url: str) -> str:
    """Check that a URL is http(s) and return 'host[:port]' for display.

    Credentials, paths and query strings are left out on purpose, because the
    label ends up in reports.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("url must start with http:// or https:// and name a host")
    return f"{parts.hostname}:{parts.port}" if parts.port else parts.hostname


def _error_detail(exc: urllib.error.HTTPError) -> str:
    """Short, safe text from an error reply such as {"error": "model not found"}."""
    try:
        data = json.loads(exc.read(2000).decode("utf-8"))
    except (ValueError, OSError):
        return ""
    message = data.get("error") if isinstance(data, dict) else None
    if not isinstance(message, str):
        return ""
    cleaned = "".join(ch for ch in message if ch.isprintable())[:200]
    return f": {cleaned}" if cleaned else ""


def post_json(
    url: str,
    payload: Any,
    *,
    headers: Mapping[str, str],
    timeout: float,
    name: str,
) -> Any:
    """POST a JSON body and return the parsed JSON reply.

    Every failure (unreachable server, timeout, HTTP error, oversized or
    invalid reply) is raised as a TargetError that mentions `name`.
    """
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=dict(headers),
        method="POST",
    )
    timeout_message = f"{name} timed out after {timeout}s"

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise TargetError(
            f"{name} answered with HTTP {exc.code}{_error_detail(exc)}"
        ) from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            raise TargetError(timeout_message) from exc
        raise TargetError(f"cannot reach {name}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise TargetError(timeout_message) from exc
    except OSError as exc:
        raise TargetError(f"connection to {name} failed: {exc}") from exc

    if len(raw) > MAX_RESPONSE_BYTES:
        raise TargetError(f"{name} sent a reply larger than the limit")

    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise TargetError(f"{name} did not return valid JSON") from exc
