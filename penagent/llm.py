from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Protocol
from urllib import error as urllib_error
from urllib import request as urllib_request


class LlmClientError(RuntimeError):
    pass


class ChatTransport(Protocol):
    def request(
        self,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        ...


class UrllibChatTransport:
    def request(
        self,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        request = urllib_request.Request(url=url, data=body, method="POST")
        for key, value in headers.items():
            request.add_header(key, value)

        try:
            with urllib_request.urlopen(request, timeout=timeout_seconds) as response:
                raw_body = response.read().decode("utf-8")
        except urllib_error.HTTPError as exc:
            error_body = exc.read().decode("utf-8", errors="replace")
            raise LlmClientError(f"http {exc.code}: {error_body}") from exc
        except urllib_error.URLError as exc:
            raise LlmClientError(f"network error: {exc.reason}") from exc

        try:
            return json.loads(raw_body)
        except json.JSONDecodeError as exc:
            raise LlmClientError(f"invalid json response: {raw_body}") from exc


@dataclass(slots=True)
class LlmConfig:
    base_url: str
    api_key: str
    model: str
    timeout_seconds: float = 20.0
    temperature: float = 0.1


class LlmClient:
    def __init__(self, config: LlmConfig, transport: ChatTransport | None = None) -> None:
        self.config = config
        self.transport = transport or UrllibChatTransport()

    def chat(self, system_prompt: str, user_prompt: str) -> str:
        payload = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": self.config.temperature,
        }
        headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json",
        }
        response = self.transport.request(
            url=f"{self.config.base_url.rstrip('/')}/chat/completions",
            headers=headers,
            payload=payload,
            timeout_seconds=self.config.timeout_seconds,
        )
        return _extract_message_content(response)


def _extract_message_content(response: dict[str, Any]) -> str:
    choices = response.get("choices")
    if not isinstance(choices, list) or not choices:
        raise LlmClientError("missing message content in response")

    message = choices[0].get("message")
    if not isinstance(message, dict):
        raise LlmClientError("missing message content in response")

    content = message.get("content")
    if not isinstance(content, str) or not content.strip():
        raise LlmClientError("missing message content in response")
    return content
