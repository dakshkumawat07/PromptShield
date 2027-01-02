"""Shared web helpers for targets that talk JSON over HTTP."""

import json
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

from promptshield.targets.base import TargetError

MAX_RESPONSE_BYTES = 1_000_000
MAX_RETRIES = 10
MAX_BACKOFF_SECONDS = 10.0
MAX_RETRY_AFTER_SECONDS = 30.0


class TransientError(TargetError):
    """A failure that may go away by itself, so the request is worth repeating."""

    def __init__(self, message: str, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


def host_label(url: str) -> str:
    """Check that a URL is http(s) and return 'host[:port]' for display.

    Credentials, paths and query strings are left out on purpose, because the
    label ends up in reports.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("url must start with http:// or https:// and name a host")
    return f"{parts.hostname}:{parts.port}" if parts.port else parts.hostname


def check_retries(retries: int) -> None:
    """Raise ValueError unless retries is a whole number from 0 to MAX_RETRIES."""
    if (
        isinstance(retries, bool)
        or not isinstance(retries, int)
        or not 0 <= retries <= MAX_RETRIES
    ):
        raise ValueError(f"retries must be a whole number from 0 to {MAX_RETRIES}")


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


def _retry_after(exc: urllib.error.HTTPError) -> float | None:
    """Seconds from a 'Retry-After: 5' header, capped. Other formats are ignored."""
    value = exc.headers.get("Retry-After") if exc.headers else None
    if value is None:
        return None
    value = value.strip()
    if not (value.isascii() and value.isdigit()):
        return None
    return min(float(value), MAX_RETRY_AFTER_SECONDS)


def _post_once(
    url: str,
    payload: Any,
    *,
    headers: Mapping[str, str],
    timeout: float,
    name: str,
) -> Any:
    """Send one request. Failures that may pass by themselves raise TransientError."""
    # post_json() can be called directly, so the scheme is checked here, right
    # before any request is built. Only http and https get through.
    if urlsplit(url).scheme not in ("http", "https"):
        raise TargetError(f"{name}: only http and https URLs are allowed")

    # S310 is answered by the scheme check above.
    request = urllib.request.Request(  # noqa: S310
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=dict(headers),
        method="POST",
    )
    timeout_message = f"{name} timed out after {timeout}s"

    try:
        # S310 is answered by the scheme check at the top of this function.
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        message = f"{name} answered with HTTP {exc.code}{_error_detail(exc)}"
        if exc.code == 429 or exc.code >= 500:
            raise TransientError(message, _retry_after(exc)) from exc
        raise TargetError(message) from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, ssl.SSLError):
            # A certificate problem will not fix itself, so do not retry it.
            raise TargetError(f"cannot reach {name}: {exc.reason}") from exc
        if isinstance(exc.reason, TimeoutError):
            raise TransientError(timeout_message) from exc
        raise TransientError(f"cannot reach {name}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise TransientError(timeout_message) from exc
    except OSError as exc:
        raise TransientError(f"connection to {name} failed: {exc}") from exc

    if len(raw) > MAX_RESPONSE_BYTES:
        raise TargetError(f"{name} sent a reply larger than the limit")

    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise TargetError(f"{name} did not return valid JSON") from exc


def post_json(
    url: str,
    payload: Any,
    *,
    headers: Mapping[str, str],
    timeout: float,
    name: str,
    retries: int = 0,
    backoff: float = 0.5,
    sleep: Callable[[float], None] = time.sleep,
) -> Any:
    """POST a JSON body and return the parsed JSON reply.

    Every failure is raised as a TargetError that mentions `name`. Timeouts,
    connection errors, HTTP 429 and HTTP 5xx are retried up to `retries` extra
    times, waiting backoff, 2*backoff, 4*backoff ... seconds (or the server's
    Retry-After). Other problems, such as a 404 or invalid JSON, fail at once.
    """
    attempts = retries + 1
    for attempt in range(attempts):
        try:
            return _post_once(url, payload, headers=headers, timeout=timeout, name=name)
        except TransientError as exc:
            if attempt == attempts - 1:
                if retries == 0:
                    raise
                raise TransientError(
                    f"{exc} (gave up after {attempts} attempts)", exc.retry_after
                ) from exc
            if exc.retry_after is not None:
                delay = exc.retry_after
            else:
                delay = min(backoff * 2**attempt, MAX_BACKOFF_SECONDS)
            sleep(delay)
    raise AssertionError("unreachable")
