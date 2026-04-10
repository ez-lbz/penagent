import unittest

from penagent.__main__ import _build_demo_registry, _build_runtime_registry
from penagent.agents import MainAgent
from penagent.browser_tool import AgentBrowserTool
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


if __name__ == "__main__":
    unittest.main()
