from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass
import json
import time
from typing import Any, Protocol
from urllib import error as urllib_error
from urllib import request as urllib_request

from penagent.models import ChallengeDefinition, EvidenceRecord


class ChallengeClient(Protocol):
    def fetch_challenge(self) -> ChallengeDefinition:
        ...

    def has_hint(self) -> bool:
        ...

    def fetch_hint(self, challenge_id: str) -> str:
        ...

    def submit_flag(self, challenge_id: str, flag: str) -> bool:
        ...

    def submit_flag_detail(self) -> dict[str, Any]:
        ...

    def stop_challenge(self, challenge_id: str) -> None:
        ...


class PlatformClientError(RuntimeError):
    pass


class SimpleRateLimiter:
    def __init__(self, min_interval_seconds: float = 0.35) -> None:
        self.min_interval_seconds = max(min_interval_seconds, 0.0)
        self._last_call_time = 0.0

    def wait(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_call_time
        if elapsed < self.min_interval_seconds:
            time.sleep(self.min_interval_seconds - elapsed)
        self._last_call_time = time.monotonic()


class HttpTransport(Protocol):
    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any] | None,
        timeout_seconds: float,
    ) -> dict[str, Any]:
        ...


class UrllibHttpTransport:
    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any] | None,
        timeout_seconds: float,
    ) -> dict[str, Any]:
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")

        request = urllib_request.Request(url=url, data=body, method=method)
        for key, value in headers.items():
            request.add_header(key, value)

        try:
            with urllib_request.urlopen(request, timeout=timeout_seconds) as response:
                raw_body = response.read().decode("utf-8")
        except urllib_error.HTTPError as exc:
            error_body = exc.read().decode("utf-8", errors="replace")
            try:
                error_payload = json.loads(error_body)
            except json.JSONDecodeError:
                raise PlatformClientError(f"http {exc.code}: {error_body}") from exc
            code = error_payload.get("code")
            message = error_payload.get("message", error_body)
            raise PlatformClientError(f"http {exc.code}: code={code} message={message}") from exc
        except urllib_error.URLError as exc:
            raise PlatformClientError(f"network error: {exc.reason}") from exc

        if not raw_body:
            return {}

        try:
            return json.loads(raw_body)
        except json.JSONDecodeError as exc:
            raise PlatformClientError(f"invalid json response: {raw_body}") from exc


@dataclass(slots=True)
class ApiClientConfig:
    base_url: str
    agent_token: str
    preferred_code: str | None = None
    timeout_seconds: float = 10.0
    min_interval_seconds: float = 0.35
    auto_start: bool = True


class HttpApiChallengeClient:
    def __init__(
        self,
        config: ApiClientConfig,
        transport: HttpTransport | None = None,
    ) -> None:
        self.config = config
        self.transport = transport or UrllibHttpTransport()
        self.rate_limiter = SimpleRateLimiter(config.min_interval_seconds)
        self._active_code: str | None = None
        self._hint_viewed = False
        self._last_submit_result: dict[str, Any] = {}

    def list_challenges(self) -> dict[str, Any]:
        data = self._request("GET", "/challenges")
        if not isinstance(data, dict):
            raise PlatformClientError("/challenges response data is not an object")
        return data

    def fetch_challenge(self) -> ChallengeDefinition:
        data = self.list_challenges()
        challenges = data.get("challenges")
        if not isinstance(challenges, list) or not challenges:
            raise PlatformClientError("no visible challenges from platform")

        challenge_item = _select_challenge(challenges, self.config.preferred_code)
        challenge_code = str(challenge_item.get("code", "")).strip()
        if not challenge_code:
            raise PlatformClientError("selected challenge has empty code")

        entrypoints = _extract_entrypoints(challenge_item.get("entrypoint"))
        should_start = self.config.auto_start and challenge_item.get("instance_status") != "running"
        if should_start:
            start_data = self._request("POST", "/start_challenge", {"code": challenge_code})
            entrypoints = _extract_start_entrypoints(start_data, fallback=entrypoints)
            if not entrypoints:
                entrypoints = self._wait_for_entrypoints(challenge_code, fallback=entrypoints)

        self._active_code = challenge_code
        self._hint_viewed = bool(challenge_item.get("hint_viewed", False))
        return _to_challenge_definition(challenge_item, entrypoints)

    def has_hint(self) -> bool:
        return self._active_code is not None and not self._hint_viewed

    def fetch_hint(self, challenge_id: str) -> str:
        data = self._request("POST", "/hint", {"code": challenge_id})
        self._hint_viewed = True
        if not isinstance(data, dict):
            return ""
        hint_value = data.get("hint_content")
        return str(hint_value) if hint_value else ""

    def submit_flag(self, challenge_id: str, flag: str) -> bool:
        data = self._request("POST", "/submit", {"code": challenge_id, "flag": flag})
        if not isinstance(data, dict):
            self._last_submit_result = {}
            return False
        self._last_submit_result = dict(data)
        return bool(data.get("correct", False))

    def submit_flag_detail(self) -> dict[str, Any]:
        return dict(self._last_submit_result)

    def stop_challenge(self, challenge_id: str) -> None:
        self._request("POST", "/stop_challenge", {"code": challenge_id})
        if self._active_code == challenge_id:
            self._active_code = None

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        self.rate_limiter.wait()

        normalized_path = path if path.startswith("/") else f"/{path}"
        headers = {"Agent-Token": self.config.agent_token}
        if payload is not None:
            headers["Content-Type"] = "application/json"

        url = f"{self.config.base_url.rstrip('/')}{normalized_path}"
        try:
            raw_response = self.transport.request(
                method=method,
                url=url,
                headers=headers,
                payload=payload,
                timeout_seconds=self.config.timeout_seconds,
            )
        except PlatformClientError as exc:
            if "http 429" not in str(exc):
                raise
            time.sleep(max(self.config.min_interval_seconds, 0.4))
            raw_response = self.transport.request(
                method=method,
                url=url,
                headers=headers,
                payload=payload,
                timeout_seconds=self.config.timeout_seconds,
            )

        return _unwrap_platform_envelope(raw_response)

    def _wait_for_entrypoints(self, challenge_code: str, fallback: list[str]) -> list[str]:
        for _ in range(5):
            data = self.list_challenges()
            challenges = data.get("challenges") if isinstance(data, dict) else None
            if not isinstance(challenges, list):
                continue
            for item in challenges:
                if str(item.get("code", "")) != challenge_code:
                    continue
                extracted = _extract_entrypoints(item.get("entrypoint"))
                if extracted:
                    return extracted
            time.sleep(max(self.config.min_interval_seconds, 0.35))
        return fallback


class McpToolCaller(Protocol):
    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        ...


class McpSdkToolCaller:
    def __init__(self, mcp_url: str, agent_token: str) -> None:
        self.mcp_url = mcp_url
        self.agent_token = agent_token

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        if running_loop is not None and running_loop.is_running():
            raise PlatformClientError(
                "McpSdkToolCaller cannot run inside an existing event loop; "
                "inject a custom async caller for framework runtime"
            )

        return asyncio.run(self._call_tool_async(tool_name, arguments))

    async def _call_tool_async(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            from mcp import ClientSession
            from mcp.client.streamable_http import streamablehttp_client
        except ImportError as exc:
            raise PlatformClientError("mcp sdk missing; install with `pip install mcp`") from exc

        headers = {"Authorization": f"Bearer {self.agent_token}"}
        async with streamablehttp_client(self.mcp_url, headers=headers) as (read_stream, write_stream, _):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                result = await session.call_tool(tool_name, arguments=arguments)

        parsed_items: list[dict[str, Any]] = []
        for content in result.content:
            text = getattr(content, "text", None)
            if not text:
                continue
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = {"message": text}
            unwrapped = _unwrap_platform_envelope(parsed)
            if isinstance(unwrapped, dict):
                parsed_items.append(unwrapped)

        if not parsed_items:
            return {}
        if len(parsed_items) == 1:
            return parsed_items[0]

        merged: dict[str, Any] = {}
        for item in parsed_items:
            merged.update(item)
        return merged


@dataclass(slots=True)
class McpClientConfig:
    mcp_url: str
    agent_token: str
    preferred_code: str | None = None
    min_interval_seconds: float = 0.35
    auto_start: bool = True


class McpChallengeClient:
    def __init__(
        self,
        tool_caller: McpToolCaller,
        preferred_code: str | None = None,
        auto_start: bool = True,
        min_interval_seconds: float = 0.35,
    ) -> None:
        self.tool_caller = tool_caller
        self.preferred_code = preferred_code
        self.auto_start = auto_start
        self.rate_limiter = SimpleRateLimiter(min_interval_seconds)
        self._active_code: str | None = None
        self._hint_viewed = False
        self._last_submit_result: dict[str, Any] = {}

    @classmethod
    def from_sdk(cls, config: McpClientConfig) -> "McpChallengeClient":
        return cls(
            tool_caller=McpSdkToolCaller(config.mcp_url, config.agent_token),
            preferred_code=config.preferred_code,
            auto_start=config.auto_start,
            min_interval_seconds=config.min_interval_seconds,
        )

    def list_challenges(self) -> dict[str, Any]:
        data = self._call_tool("list_challenges", {})
        if not isinstance(data, dict):
            raise PlatformClientError("list_challenges result is not an object")
        return data

    def fetch_challenge(self) -> ChallengeDefinition:
        data = self.list_challenges()
        challenges = data.get("challenges")
        if not isinstance(challenges, list) or not challenges:
            raise PlatformClientError("no visible challenges from mcp server")

        challenge_item = _select_challenge(challenges, self.preferred_code)
        challenge_code = str(challenge_item.get("code", "")).strip()
        if not challenge_code:
            raise PlatformClientError("selected challenge has empty code")

        entrypoints = _extract_entrypoints(challenge_item.get("entrypoint"))
        should_start = self.auto_start and challenge_item.get("instance_status") != "running"
        if should_start:
            start_data = self._call_tool("start_challenge", {"code": challenge_code})
            entrypoints = _extract_start_entrypoints(start_data, fallback=entrypoints)
            if not entrypoints:
                entrypoints = self._wait_for_entrypoints(challenge_code, fallback=entrypoints)

        self._active_code = challenge_code
        self._hint_viewed = bool(challenge_item.get("hint_viewed", False))
        return _to_challenge_definition(challenge_item, entrypoints)

    def has_hint(self) -> bool:
        return self._active_code is not None and not self._hint_viewed

    def fetch_hint(self, challenge_id: str) -> str:
        data = self._call_tool("view_hint", {"code": challenge_id})
        self._hint_viewed = True
        if not isinstance(data, dict):
            return ""
        hint_value = data.get("hint_content")
        return str(hint_value) if hint_value else ""

    def submit_flag(self, challenge_id: str, flag: str) -> bool:
        data = self._call_tool("submit_flag", {"code": challenge_id, "flag": flag})
        if not isinstance(data, dict):
            self._last_submit_result = {}
            return False
        self._last_submit_result = dict(data)
        return bool(data.get("correct", False))

    def submit_flag_detail(self) -> dict[str, Any]:
        return dict(self._last_submit_result)

    def stop_challenge(self, challenge_id: str) -> None:
        self._call_tool("stop_challenge", {"code": challenge_id})
        if self._active_code == challenge_id:
            self._active_code = None

    def _call_tool(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        self.rate_limiter.wait()
        try:
            result = self.tool_caller.call_tool(tool_name, arguments)
        except Exception as exc:  # pragma: no cover - safety wrapper
            raise PlatformClientError(f"mcp tool `{tool_name}` failed: {exc}") from exc
        return _unwrap_platform_envelope(result)

    def _wait_for_entrypoints(self, challenge_code: str, fallback: list[str]) -> list[str]:
        for _ in range(5):
            data = self.list_challenges()
            challenges = data.get("challenges") if isinstance(data, dict) else None
            if not isinstance(challenges, list):
                continue
            for item in challenges:
                if str(item.get("code", "")) != challenge_code:
                    continue
                extracted = _extract_entrypoints(item.get("entrypoint"))
                if extracted:
                    return extracted
            time.sleep(self.rate_limiter.min_interval_seconds if self.rate_limiter.min_interval_seconds > 0 else 0.35)
        return fallback


class InMemoryChallengeClient:
    def __init__(
        self,
        challenge: ChallengeDefinition,
        hints: list[str] | None = None,
        accepted_flags: set[str] | None = None,
    ) -> None:
        self.challenge = challenge
        self._hints = deque(hints or [])
        self.accepted_flags = set(accepted_flags or set())
        self.submissions: list[str] = []
        self.hint_requests = 0
        self.stopped_challenges: list[str] = []
        self._submitted_flags: set[str] = set()
        self._last_submit_result: dict[str, Any] = {}

    def fetch_challenge(self) -> ChallengeDefinition:
        return self.challenge

    def has_hint(self) -> bool:
        return bool(self._hints)

    def fetch_hint(self, challenge_id: str) -> str:
        self.hint_requests += 1
        return self._hints.popleft() if self._hints else ""

    def submit_flag(self, challenge_id: str, flag: str) -> bool:
        self.submissions.append(flag)
        correct = flag in self.accepted_flags and flag not in self._submitted_flags
        if correct:
            self._submitted_flags.add(flag)
        self._last_submit_result = {
            "correct": correct,
            "message": "ok" if correct else "incorrect",
            "flag_count": max(len(self.accepted_flags), 1),
            "flag_got_count": len(self._submitted_flags),
        }
        return correct

    def submit_flag_detail(self) -> dict[str, Any]:
        return dict(self._last_submit_result)

    def stop_challenge(self, challenge_id: str) -> None:
        self.stopped_challenges.append(challenge_id)


class InMemoryEvidenceStore:
    def __init__(self) -> None:
        self.records: list[EvidenceRecord] = []

    def save(
        self,
        phase: str,
        tool: str,
        summary: str,
        metadata: dict[str, str] | None = None,
    ) -> None:
        record = EvidenceRecord(
            phase=phase,
            tool=tool,
            summary=summary,
            metadata=dict(metadata or {}),
        )
        self.records.append(record)


def _unwrap_platform_envelope(payload: Any) -> Any:
    if not isinstance(payload, dict):
        return payload

    if "code" in payload and "message" in payload:
        code = payload.get("code")
        if code != 0:
            message = str(payload.get("message", "platform request failed"))
            raise PlatformClientError(message)
        return payload.get("data")

    return payload


def _select_challenge(challenges: list[dict[str, Any]], preferred_code: str | None) -> dict[str, Any]:
    if preferred_code:
        for item in challenges:
            if str(item.get("code", "")) == preferred_code:
                return item
        raise PlatformClientError(f"preferred challenge code not found: {preferred_code}")

    unsolved = []
    for item in challenges:
        flag_count = int(item.get("flag_count", 0) or 0)
        got_count = int(item.get("flag_got_count", 0) or 0)
        if got_count < flag_count:
            unsolved.append(item)

    if unsolved:
        unsolved.sort(key=lambda value: (int(value.get("level", 0) or 0), str(value.get("title", ""))))
        return unsolved[0]

    return challenges[0]


def _extract_entrypoints(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def _extract_start_entrypoints(start_data: Any, fallback: list[str]) -> list[str]:
    if isinstance(start_data, list):
        extracted = _extract_entrypoints(start_data)
        return extracted or fallback

    if isinstance(start_data, dict):
        extracted = _extract_entrypoints(start_data.get("entrypoint"))
        if extracted:
            return extracted
        # API may return {"already_completed": true}
        if bool(start_data.get("already_completed", False)):
            return fallback

    return fallback


def _normalize_entrypoint(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return ""
    if "://" in cleaned:
        return cleaned
    return f"http://{cleaned}"


def _to_challenge_definition(challenge_item: dict[str, Any], entrypoints: list[str]) -> ChallengeDefinition:
    challenge_code = str(challenge_item.get("code", "")).strip()
    title = str(challenge_item.get("title", challenge_code))
    difficulty = str(challenge_item.get("difficulty", "unknown"))

    primary_entry = entrypoints[0] if entrypoints else ""
    entry_url = _normalize_entrypoint(primary_entry)

    return ChallengeDefinition(
        challenge_id=challenge_code,
        title=title,
        category=difficulty,
        target=primary_entry,
        entry_url=entry_url,
        known_limits=["authorized-competition-only"],
        level=int(challenge_item.get("level", 0) or 0),
        total_score=int(challenge_item.get("total_score", 0) or 0),
        total_got_score=int(challenge_item.get("total_got_score", 0) or 0),
        flag_count=int(challenge_item.get("flag_count", 0) or 0),
        flag_got_count=int(challenge_item.get("flag_got_count", 0) or 0),
        instance_status=str(challenge_item.get("instance_status", "")),
        entrypoints=entrypoints,
    )

