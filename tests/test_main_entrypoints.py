import os
from pathlib import Path
import tempfile
import unittest
from argparse import Namespace
from unittest.mock import patch

from penagent.__main__ import (
    _build_demo_registry,
    _build_llm_client,
    _build_runtime_registry,
    _load_dotenv_file,
    build_api_orchestrator,
    build_mcp_orchestrator,
)
from penagent.agents import MainAgent
from penagent.browser_tool import AgentBrowserTool
from penagent.docker_tools import DirsearchTool, KaliShellTool, PythonPocTool, SqlmapTool
from penagent.http_tool import SessionAwareHttpTool
from penagent.llm import LlmClient
from penagent.models import ChallengeDefinition, CurrentPlan, RunState
from penagent.tools import ScriptedTool


class MainEntrypointTests(unittest.TestCase):
    def test_demo_registry_keeps_scripted_browser(self):
        registry = _build_demo_registry(mode="success")
        self.assertIsInstance(registry._tools["browser"], ScriptedTool)

    def test_runtime_registry_uses_real_docker_tools(self):
        registry = _build_runtime_registry()
        self.assertIsInstance(registry._tools["browser"], AgentBrowserTool)
        self.assertIsInstance(registry._tools["http_request"], SessionAwareHttpTool)
        self.assertIsInstance(registry._tools["dirscan"], DirsearchTool)
        self.assertIsInstance(registry._tools["sqlmap"], SqlmapTool)
        self.assertIsInstance(registry._tools["kali_shell"], KaliShellTool)
        self.assertIsInstance(registry._tools["python_poc"], PythonPocTool)
        self.assertEqual("sqlmap", registry.recommend_tool("attack:parameter-injection"))

    def test_browser_attack_actions_use_entry_url_instead_of_raw_target(self):
        challenge = ChallengeDefinition(
            challenge_id="web-001",
            title="Portal",
            category="web",
            target="10.0.0.5:8080",
            entry_url="http://10.0.0.5:8080",
        )
        state = RunState(
            challenge=challenge,
            current_plan=CurrentPlan(
                objective="collect evidence",
                candidate_paths=["attack:frontend-signature"],
            ),
        )
        registry = _build_runtime_registry()

        action = MainAgent().choose_action(state, registry)

        self.assertIsNotNone(action)
        self.assertEqual("http://10.0.0.5:8080", action.payload["target"])

    def test_build_llm_client_uses_cli_values(self):
        args = Namespace(
            llm_base_url="https://tokenhub.tencentmaas.com/v1",
            llm_api_key="sk-test",
            llm_model="ep-jsc7o0kw",
            llm_timeout=6.5,
        )

        client = _build_llm_client(args)

        self.assertIsInstance(client, LlmClient)
        self.assertEqual("https://tokenhub.tencentmaas.com/v1", client.config.base_url)
        self.assertEqual("sk-test", client.config.api_key)
        self.assertEqual("ep-jsc7o0kw", client.config.model)
        self.assertEqual(6.5, client.config.timeout_seconds)

    def test_build_llm_client_uses_env_values_when_cli_missing(self):
        args = Namespace(
            llm_base_url="",
            llm_api_key="",
            llm_model="",
            llm_timeout=0.0,
        )
        with patch.dict(
            os.environ,
            {
                "PENAGENT_LLM_BASE_URL": "https://tokenhub.tencentmaas.com/v1",
                "PENAGENT_LLM_API_KEY": "sk-env",
                "PENAGENT_LLM_MODEL": "ep-jsc7o0kw",
                "PENAGENT_LLM_TIMEOUT": "8.0",
            },
            clear=False,
        ):
            client = _build_llm_client(args)

        self.assertIsInstance(client, LlmClient)
        self.assertEqual("sk-env", client.config.api_key)
        self.assertEqual(8.0, client.config.timeout_seconds)

    def test_load_dotenv_file_imports_llm_settings(self):
        args = Namespace(
            llm_base_url="",
            llm_api_key="",
            llm_model="",
            llm_timeout=0.0,
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            env_path = Path(temp_dir) / ".env"
            env_path.write_text(
                "\n".join(
                    [
                        "PENAGENT_LLM_BASE_URL=https://tokenhub.tencentmaas.com/v1",
                        "PENAGENT_LLM_API_KEY=sk-dotenv",
                        "PENAGENT_LLM_MODEL=ep-jsc7o0kw",
                        "PENAGENT_LLM_TIMEOUT=7.5",
                    ]
                ),
                encoding="utf-8",
            )
            with patch.dict(os.environ, {}, clear=True):
                _load_dotenv_file(str(env_path))
                client = _build_llm_client(args)

        self.assertIsInstance(client, LlmClient)
        self.assertEqual("https://tokenhub.tencentmaas.com/v1", client.config.base_url)
        self.assertEqual("sk-dotenv", client.config.api_key)
        self.assertEqual("ep-jsc7o0kw", client.config.model)
        self.assertEqual(7.5, client.config.timeout_seconds)

    def test_build_api_orchestrator_uses_server_host_and_agent_token_from_env(self):
        args = Namespace(
            api_base_url="",
            agent_token="",
            challenge_code="",
            llm_base_url="",
            llm_api_key="",
            llm_model="",
            llm_timeout=0.0,
        )
        with patch.dict(
            os.environ,
            {
                "SERVER_HOST": "platform.local:8080",
                "AGENT_TOKEN": "agent-from-env",
            },
            clear=True,
        ):
            orchestrator = build_api_orchestrator(args)

        self.assertEqual("http://platform.local:8080/api", orchestrator.challenge_client.config.base_url)
        self.assertEqual("agent-from-env", orchestrator.challenge_client.config.agent_token)

    def test_build_api_orchestrator_appends_api_suffix_for_raw_host(self):
        args = Namespace(
            api_base_url="http://platform.local:8080",
            agent_token="agent-cli",
            challenge_code="",
            llm_base_url="",
            llm_api_key="",
            llm_model="",
            llm_timeout=0.0,
        )

        orchestrator = build_api_orchestrator(args)

        self.assertEqual("http://platform.local:8080/api", orchestrator.challenge_client.config.base_url)
        self.assertEqual("agent-cli", orchestrator.challenge_client.config.agent_token)

    def test_build_mcp_orchestrator_uses_server_host_and_agent_token_from_env(self):
        args = Namespace(
            mcp_url="",
            agent_token="",
            challenge_code="",
            llm_base_url="",
            llm_api_key="",
            llm_model="",
            llm_timeout=0.0,
        )
        with patch.dict(
            os.environ,
            {
                "SERVER_HOST": "platform.local:8080",
                "AGENT_TOKEN": "agent-from-env",
            },
            clear=True,
        ):
            orchestrator = build_mcp_orchestrator(args)

        self.assertEqual("http://platform.local:8080/mcp", orchestrator.challenge_client.tool_caller.mcp_url)
        self.assertEqual("agent-from-env", orchestrator.challenge_client.tool_caller.agent_token)

    def test_build_mcp_orchestrator_appends_mcp_suffix_for_raw_host(self):
        args = Namespace(
            mcp_url="http://platform.local:8080",
            agent_token="agent-cli",
            challenge_code="",
            llm_base_url="",
            llm_api_key="",
            llm_model="",
            llm_timeout=0.0,
        )

        orchestrator = build_mcp_orchestrator(args)

        self.assertEqual("http://platform.local:8080/mcp", orchestrator.challenge_client.tool_caller.mcp_url)
        self.assertEqual("agent-cli", orchestrator.challenge_client.tool_caller.agent_token)


if __name__ == "__main__":
    unittest.main()
