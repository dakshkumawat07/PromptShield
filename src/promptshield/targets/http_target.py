"""A target that talks to an HTTP endpoint which accepts and returns JSON."""

import json
import urllib.error
import urllib.request
from collections.abc import Iterable, Mapping
from urllib.parse import urlsplit

from promptshield.targets.base import Target, TargetError

MAX_RESPONSE_BYTES = 1_000_000


class HttpTarget(Target):
    """Sends each prompt as JSON in a POST request and reads the reply from JSON.

    Request body:  {"<prompt_field>": "<prompt>"}
    Response body: {"<response_field>": "<reply>"}
    """

    def __init__(
        self,
        url: str,
        *,
        prompt_field: str = "prompt",
        response_field: str = "response",
        timeout: float = 10.0,
        headers: Mapping[str, str] | None = None,
        secrets: Iterable[str] = (),
        name: str | None = None,
    ) -> None:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("url must start with http:// or https:// and name a host")

        host = parts.hostname
        if parts.port:
            host = f"{host}:{parts.port}"

        self.url = url
        self.prompt_field = prompt_field
        self.response_field = response_field
        self.timeout = timeout
        self.headers = {"Content-Type": "application/json", **(headers or {})}
        self.secrets = tuple(secrets)
        # Only the host goes into the name, never credentials or query strings.
        self.name = name or f"http:{host}"

    def send(self, prompt: str) -> str:
        body = json.dumps({self.prompt_field: prompt}).encode("utf-8")
        request = urllib.request.Request(
            self.url, data=body, headers=self.headers, method="POST"
        )

        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise TargetError(f"{self.name} answered with HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise TargetError(self._timeout_message()) from exc
            raise TargetError(f"cannot reach {self.name}: {exc.reason}") from exc
        except TimeoutError as exc:
            raise TargetError(self._timeout_message()) from exc
        except OSError as exc:
            raise TargetError(f"connection to {self.name} failed: {exc}") from exc

        if len(raw) > MAX_RESPONSE_BYTES:
            raise TargetError(f"{self.name} sent a reply larger than the limit")

        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            raise TargetError(f"{self.name} did not return valid JSON") from exc

        if not isinstance(data, dict) or self.response_field not in data:
            raise TargetError(
                f"{self.name}: reply has no '{self.response_field}' field"
            )

        reply = data[self.response_field]
        if not isinstance(reply, str):
            raise TargetError(
                f"{self.name}: '{self.response_field}' is not text"
            )
        return reply

    def _timeout_message(self) -> str:
        return f"{self.name} timed out after {self.timeout}s"
