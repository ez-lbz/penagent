from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os

from penagent.agents import AdvisorAgent, MainAgent
from penagent.browser_tool import AgentBrowserTool
from penagent.docker_tools import DirsearchTool, KaliShellTool, PythonPocTool, SqlmapTool
from penagent.http_tool import SessionAwareHttpTool
from penagent.llm import LlmClient, LlmConfig
from penagent.knowledge import RetrievalKnowledgeBase
from penagent.models import ChallengeDefinition, ToolResponse
from penagent.orchestrator import Orchestrator
from penagent.services import (
    ApiClientConfig,
    HttpApiChallengeClient,
    InMemoryChallengeClient,
    InMemoryEvidenceStore,
    McpChallengeClient,
    McpClientConfig,
)
from penagent.state import StateManager
from penagent.telemetry import TraceRecorder
from penagent.tools import DEFAULT_TOOL_INDEX, ScriptedTool, ToolRegistry


RUNTIME_TOOL_RULES = dict(DEFAULT_TOOL_INDEX)


def _load_dotenv_file(path: str = ".env") -> None:
    if not path or not os.path.exists(path):
        return

    with open(path, encoding="utf-8-sig") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()

            key, separator, value = line.partition("=")
            if not separator:
                continue

            normalized_key = key.strip()
            normalized_value = value.strip()
            if not normalized_key:
                continue

            if (
                len(normalized_value) >= 2
                and normalized_value[0] == normalized_value[-1]
                and normalized_value[0] in {"'", '"'}
            ):
                normalized_value = normalized_value[1:-1]

            if not os.environ.get(normalized_key):
                os.environ[normalized_key] = normalized_value


def _get_env_value(*names: str, default: str = "") -> str:
    for name in names:
        value = os.getenv(name, "").strip()
        if value:
            return value
    return default


def _resolve_platform_url(explicit_url: str, server_host: str, suffix: str) -> str:
    candidate = explicit_url or server_host
    if not candidate:
        return ""

    normalized = candidate.rstrip("/")
    if not normalized.startswith(("http://", "https://")):
        normalized = f"http://{normalized}"
    suffix_path = "/" + suffix.strip("/")
    if normalized.endswith(suffix_path):
        return normalized
    return f"{normalized}{suffix_path}"

def _build_demo_registry(mode: str = "success") -> ToolRegistry:
    registry = ToolRegistry()

    if mode == "hint":
        registry.register(
            ScriptedTool(
                name="http_request",
                responses={
                    "recon:homepage": [
                        ToolResponse(
                            success=True,
                            evidence="homepage has no direct entry",
                            attack_surfaces=["homepage-no-entry"],
                        )
                    ]
                },
            )
        )
        registry.register(
            ScriptedTool(
                name="dirscan",
                responses={
                    "attack:homepage-no-entry": [
                        ToolResponse(success=False, evidence="empty dirscan result", reason="empty-result"),
                        ToolResponse(success=False, evidence="still empty after retry", reason="empty-result"),
                    ]
                },
            )
        )
        registry.register(
            ScriptedTool(
                name="sqlmap",
                responses={
                    "attack:parameter-injection": [
                        ToolResponse(success=True, evidence="injection proof by hint", flag="flag{demo}")
                    ]
                },
            )
        )
    else:
        registry.register(
            ScriptedTool(
                name="browser",
                responses={},
            )
        )
        registry.register(
            ScriptedTool(
                name="browser",
                responses={
                },
            )
        )
        registry.register(
            ScriptedTool(
                name="http_request",
                responses={
                    "recon:homepage": [
                        ToolResponse(
                            success=True,
                            evidence="homepage exposes id parameter",
                            attack_surfaces=["parameter-injection"],
                        )
                    ]
                },
            )
        )
        registry.register(
            ScriptedTool(
                name="sqlmap",
                responses={
                    "attack:parameter-injection": [
                        ToolResponse(
                            success=True,
                            evidence="got a verifiable flag",
                            flag="flag{demo}",
                        )
                    ]
                },
            )
        )

    return registry


def _build_placeholder_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(
        ScriptedTool(
            name="http_request",
            responses={
                "recon:homepage": [
                    ToolResponse(success=True, evidence="recon placeholder", attack_surfaces=["homepage-no-entry"])
                ]
            },
        )
    )
    registry.register(ScriptedTool(name="browser", responses={}))
    registry.register(
        ScriptedTool(
            name="dirscan",
            responses={
                "attack:homepage-no-entry": [
                    ToolResponse(success=False, evidence="placeholder: toolchain not integrated", reason="todo")
                ]
            },
        )
    )
    return registry


def _build_runtime_registry() -> ToolRegistry:
    registry = ToolRegistry(rules=RUNTIME_TOOL_RULES)
    registry.register(AgentBrowserTool())
    registry.register(SessionAwareHttpTool())
    registry.register(DirsearchTool())
    registry.register(SqlmapTool())
    registry.register(KaliShellTool())
    registry.register(PythonPocTool())
    return registry


def _build_llm_client(args: argparse.Namespace) -> LlmClient | None:
    base_url = args.llm_base_url or _get_env_value("PENAGENT_LLM_BASE_URL", "LLM_BASE_URL")
    api_key = args.llm_api_key or _get_env_value("PENAGENT_LLM_API_KEY", "LLM_API_KEY")
    model = args.llm_model or _get_env_value("PENAGENT_LLM_MODEL", "LLM_MODEL")
    timeout_seconds = args.llm_timeout or float(
        _get_env_value("PENAGENT_LLM_TIMEOUT", "LLM_TIMEOUT", default="20")
    )
    if not base_url or not api_key or not model:
        return None
    return LlmClient(
        LlmConfig(
            base_url=base_url,
            api_key=api_key,
            model=model,
            timeout_seconds=timeout_seconds,
        )
    )


def _build_agents(args: argparse.Namespace) -> tuple[MainAgent, AdvisorAgent]:
    llm_client = _build_llm_client(args)
    knowledge_base = RetrievalKnowledgeBase.auto()
    return MainAgent(knowledge_base=knowledge_base, llm_client=llm_client), AdvisorAgent(
        llm_client=llm_client,
        knowledge_base=knowledge_base,
    )


def build_demo_orchestrator(mode: str = "success", args: argparse.Namespace | None = None) -> Orchestrator:
    challenge = ChallengeDefinition(
        challenge_id="demo-web",
        title="Demo Web Challenge",
        category="web",
        target="http://demo.local",
        entry_url="http://demo.local",
        known_limits=["authorized-only"],
        expected_flag="flag{demo}",
    )

    hints = ["check id parameter"] if mode == "hint" else []
    client = InMemoryChallengeClient(
        challenge=challenge,
        hints=hints,
        accepted_flags={"flag{demo}"},
    )
    effective_args = args or argparse.Namespace(
        llm_base_url="",
        llm_api_key="",
        llm_model="",
        llm_timeout=0.0,
    )
    main_agent, advisor_agent = _build_agents(effective_args)
    return Orchestrator(
        challenge_client=client,
        tool_registry=_build_demo_registry(mode),
        evidence_store=InMemoryEvidenceStore(),
        state_manager=StateManager(advisor_interval_steps=1),
        main_agent=main_agent,
        advisor_agent=advisor_agent,
        recorder=TraceRecorder(),
    )


def build_api_orchestrator(args: argparse.Namespace) -> Orchestrator:
    server_host = _get_env_value("PENAGENT_SERVER_HOST", "SERVER_HOST")
    base_url = _resolve_platform_url(
        args.api_base_url or _get_env_value("PENAGENT_API_BASE_URL"),
        server_host,
        "api",
    )
    agent_token = args.agent_token or _get_env_value("PENAGENT_AGENT_TOKEN", "AGENT_TOKEN")

    if not base_url or not agent_token:
        raise SystemExit("api backend requires --api-base-url and --agent-token (or corresponding env vars)")

    client = HttpApiChallengeClient(
        ApiClientConfig(
            base_url=base_url,
            agent_token=agent_token,
            preferred_code=args.challenge_code or None,
        )
    )
    main_agent, advisor_agent = _build_agents(args)

    return Orchestrator(
        challenge_client=client,
        tool_registry=_build_runtime_registry(),
        evidence_store=InMemoryEvidenceStore(),
        state_manager=StateManager(advisor_interval_steps=1),
        main_agent=main_agent,
        advisor_agent=advisor_agent,
        recorder=TraceRecorder(),
    )


def build_mcp_orchestrator(args: argparse.Namespace) -> Orchestrator:
    server_host = _get_env_value("PENAGENT_SERVER_HOST", "SERVER_HOST")
    mcp_url = _resolve_platform_url(
        args.mcp_url or _get_env_value("PENAGENT_MCP_URL"),
        server_host,
        "mcp",
    )
    agent_token = args.agent_token or _get_env_value("PENAGENT_AGENT_TOKEN", "AGENT_TOKEN")

    if not mcp_url or not agent_token:
        raise SystemExit("mcp backend requires --mcp-url and --agent-token (or corresponding env vars)")

    client = McpChallengeClient.from_sdk(
        McpClientConfig(
            mcp_url=mcp_url,
            agent_token=agent_token,
            preferred_code=args.challenge_code or None,
        )
    )
    main_agent, advisor_agent = _build_agents(args)

    return Orchestrator(
        challenge_client=client,
        tool_registry=_build_runtime_registry(),
        evidence_store=InMemoryEvidenceStore(),
        state_manager=StateManager(advisor_interval_steps=1),
        main_agent=main_agent,
        advisor_agent=advisor_agent,
        recorder=TraceRecorder(),
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run penagent skeleton")
    parser.add_argument(
        "--backend",
        choices=["demo", "api", "mcp"],
        default="demo",
        help="challenge platform backend",
    )
    parser.add_argument(
        "--demo",
        choices=["success", "hint"],
        default="success",
        help="which scripted demo flow to run",
    )
    parser.add_argument(
        "--max-cycles",
        type=int,
        default=20,
        help="maximum phase transitions to execute",
    )
    parser.add_argument(
        "--trace-file",
        default="",
        help="optional output path for trace jsonl",
    )
    parser.add_argument(
        "--api-base-url",
        default="",
        help="api base url, e.g. http://host/api",
    )
    parser.add_argument(
        "--mcp-url",
        default="",
        help="mcp url, e.g. http://host/mcp",
    )
    parser.add_argument(
        "--agent-token",
        default="",
        help="team agent token",
    )
    parser.add_argument(
        "--challenge-code",
        default="",
        help="optional preferred challenge code",
    )
    parser.add_argument(
        "--llm-base-url",
        default="",
        help="OpenAI-compatible LLM base url",
    )
    parser.add_argument(
        "--llm-api-key",
        default="",
        help="OpenAI-compatible LLM api key",
    )
    parser.add_argument(
        "--llm-model",
        default="",
        help="OpenAI-compatible LLM model id",
    )
    parser.add_argument(
        "--llm-timeout",
        type=float,
        default=0.0,
        help="LLM timeout in seconds",
    )
    return parser.parse_args()


def main() -> None:
    _load_dotenv_file()
    args = parse_args()

    if args.backend == "demo":
        orchestrator = build_demo_orchestrator(mode=args.demo, args=args)
    elif args.backend == "api":
        orchestrator = build_api_orchestrator(args)
    else:
        orchestrator = build_mcp_orchestrator(args)

    state = orchestrator.run(max_cycles=args.max_cycles)

    if args.trace_file:
        orchestrator.recorder.write_jsonl(args.trace_file)

    print(json.dumps(asdict(state), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
