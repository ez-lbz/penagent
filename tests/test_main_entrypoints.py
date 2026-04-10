import os
import unittest
from argparse import Namespace
from unittest.mock import patch

from penagent.__main__ import _build_demo_registry, _build_llm_client, _build_runtime_registry
from penagent.agents import MainAgent
from penagent.browser_tool import AgentBrowserTool
from penagent.llm import LlmClient
from penagent.models import ChallengeDefinition, CurrentPlan, RunState
from penagent.tools import ScriptedTool


class MainEntrypointTests(unittest.TestCase):
    def test_demo_registry_keeps_scripted_browser(self):
        registry = _build_demo_registry(mode="success")
        self.assertIsInstance(registry._tools["browser"], ScriptedTool)

    def test_runtime_registry_uses_agent_browser_tool(self):
        registry = _build_runtime_registry()
        self.assertIsInstance(registry._tools["browser"], AgentBrowserTool)
        self.assertEqual("browser", registry.recommend_tool("attack:parameter-injection"))
        self.assertIn("dirscan", registry._tools)
        self.assertNotIn("sqlmap", registry._tools)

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


if __name__ == "__main__":
    unittest.main()
