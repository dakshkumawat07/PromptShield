"""A target for a language model running locally under Ollama."""

from collections.abc import Iterable, Mapping
from typing import Any

from promptshield.targets.base import Target, TargetError
from promptshield.targets.transport import check_retries, host_label, post_json

DEFAULT_BASE_URL = "http://127.0.0.1:11434"


class OllamaTarget(Target):
    """Sends each prompt to Ollama's /api/chat endpoint and returns the reply.

    The system prompt is the app's hidden instructions. Plant a unique test
    secret in it and pass the same secret in `secrets`, so leak attacks can be
    judged.
    """

    def __init__(
        self,
        model: str,
        *,
        system_prompt: str = "",
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 120.0,
        retries: int = 0,
        backoff: float = 0.5,
        options: Mapping[str, Any] | None = None,
        secrets: Iterable[str] = (),
        name: str | None = None,
    ) -> None:
        if not model.strip():
            raise ValueError("model must not be empty")
        host_label(base_url)  # validates the scheme and host
        check_retries(retries)

        self.model = model.strip()
        self.system_prompt = system_prompt
        self.url = base_url.rstrip("/") + "/api/chat"
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.options = dict(options) if options else {}
        self.secrets = tuple(secrets)
        self.name = name or f"ollama:{self.model}"

    def send(self, prompt: str) -> str:
        messages = []
        if self.system_prompt:
            messages.append({"role": "system", "content": self.system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
        }
        if self.options:
            payload["options"] = self.options

        data = post_json(
            self.url,
            payload,
            headers={"Content-Type": "application/json"},
            timeout=self.timeout,
            name=self.name,
            retries=self.retries,
            backoff=self.backoff,
        )

        if isinstance(data, dict) and isinstance(data.get("error"), str):
            raise TargetError(f"{self.name}: {data['error'][:200]}")

        message = data.get("message") if isinstance(data, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str):
            raise TargetError(f"{self.name}: reply has no message content")
        return content
