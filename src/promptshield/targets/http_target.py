"""A target that talks to an HTTP endpoint which accepts and returns JSON."""

from collections.abc import Iterable, Mapping

from promptshield.targets.base import Target, TargetError
from promptshield.targets.transport import host_label, post_json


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
        host = host_label(url)

        self.url = url
        self.prompt_field = prompt_field
        self.response_field = response_field
        self.timeout = timeout
        self.headers = {"Content-Type": "application/json", **(headers or {})}
        self.secrets = tuple(secrets)
        # Only the host goes into the name, never credentials or query strings.
        self.name = name or f"http:{host}"

    def send(self, prompt: str) -> str:
        data = post_json(
            self.url,
            {self.prompt_field: prompt},
            headers=self.headers,
            timeout=self.timeout,
            name=self.name,
        )

        if not isinstance(data, dict) or self.response_field not in data:
            raise TargetError(
                f"{self.name}: reply has no '{self.response_field}' field"
            )

        reply = data[self.response_field]
        if not isinstance(reply, str):
            raise TargetError(f"{self.name}: '{self.response_field}' is not text")
        return reply
