from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os

from penagent.browser_tool import AgentBrowserTool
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
from penagent.tools import ScriptedTool, ToolRegistry


def _build_demo_registry(mode: str = "success") -> ToolRegistry:
    registry = ToolRegistry()

    if mode == "hint":
        registry.register(
            ScriptedTool(
                name="browser",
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
            name="browser",
            responses={
                "recon:homepage": [
                    ToolResponse(success=True, evidence="recon placeholder", attack_surfaces=["homepage-no-entry"])
                ]
            },
        )
    )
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
    registry = ToolRegistry()
    registry.register(AgentBrowserTool())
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
    registry.register(
        ScriptedTool(
            name="sqlmap",
            responses={
                "attack:parameter-injection": [
                    ToolResponse(success=False, evidence="placeholder: toolchain not integrated", reason="todo")
                ]
            },
        )
    )
    return registry


def build_demo_orchestrator(mode: str = "success") -> Orchestrator:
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
    return Orchestrator(
        challenge_client=client,
        tool_registry=_build_demo_registry(mode),
        evidence_store=InMemoryEvidenceStore(),
        state_manager=StateManager(advisor_interval_steps=1),
        recorder=TraceRecorder(),
    )


def build_api_orchestrator(args: argparse.Namespace) -> Orchestrator:
    base_url = args.api_base_url or os.getenv("PENAGENT_API_BASE_URL", "")
    agent_token = args.agent_token or os.getenv("PENAGENT_AGENT_TOKEN", "")

    if not base_url or not agent_token:
        raise SystemExit("api backend requires --api-base-url and --agent-token (or corresponding env vars)")

    client = HttpApiChallengeClient(
        ApiClientConfig(
            base_url=base_url,
            agent_token=agent_token,
            preferred_code=args.challenge_code or None,
        )
    )

    return Orchestrator(
        challenge_client=client,
        tool_registry=_build_runtime_registry(),
        evidence_store=InMemoryEvidenceStore(),
        state_manager=StateManager(advisor_interval_steps=1),
        recorder=TraceRecorder(),
    )


def build_mcp_orchestrator(args: argparse.Namespace) -> Orchestrator:
    mcp_url = args.mcp_url or os.getenv("PENAGENT_MCP_URL", "")
    agent_token = args.agent_token or os.getenv("PENAGENT_AGENT_TOKEN", "")

    if not mcp_url or not agent_token:
        raise SystemExit("mcp backend requires --mcp-url and --agent-token (or corresponding env vars)")

    client = McpChallengeClient.from_sdk(
        McpClientConfig(
            mcp_url=mcp_url,
            agent_token=agent_token,
            preferred_code=args.challenge_code or None,
        )
    )

    return Orchestrator(
        challenge_client=client,
        tool_registry=_build_runtime_registry(),
        evidence_store=InMemoryEvidenceStore(),
        state_manager=StateManager(advisor_interval_steps=1),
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
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if args.backend == "demo":
        orchestrator = build_demo_orchestrator(mode=args.demo)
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
