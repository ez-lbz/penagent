import unittest

from penagent.agents import AdvisorAgent, MainAgent
from penagent.models import AttemptRecord, ChallengeDefinition, CurrentPlan, ReconSnapshot, RunState
from penagent.tools import ScriptedTool, ToolRegistry


class StubLlmClient:
    def __init__(self, outputs):
        self.outputs = list(outputs)
        self.calls = []

    def chat(self, system_prompt: str, user_prompt: str) -> str:
        self.calls.append({"system_prompt": system_prompt, "user_prompt": user_prompt})
        if not self.outputs:
            raise AssertionError("unexpected llm call")
        return self.outputs.pop(0)


class MainAgentLlmTests(unittest.TestCase):
    def test_build_recon_request_uses_llm_json_output(self):
        challenge = ChallengeDefinition(
            challenge_id="web-001",
            title="Portal",
            category="web",
            target="10.0.0.8:8080",
            entry_url="http://10.0.0.8:8080",
        )
        state = RunState(challenge=challenge)
        agent = MainAgent(
            llm_client=StubLlmClient(
                [
                    '{"tool_name":"browser","scenario":"recon:homepage","objective":"先看首页","payload":{"target":"http://10.0.0.8:8080"}}'
                ]
            )
        )

        request = agent.build_recon_request(state)

        self.assertEqual("browser", request.tool_name)
        self.assertEqual("recon:homepage", request.scenario)
        self.assertEqual("http://10.0.0.8:8080", request.payload["target"])

    def test_build_attack_plan_falls_back_when_llm_returns_invalid_json(self):
        state = RunState(
            recon_snapshot=ReconSnapshot(attack_surfaces=["parameter-injection"]),
        )
        agent = MainAgent(llm_client=StubLlmClient(["not-json"]))

        plan = agent.build_attack_plan(state)

        self.assertEqual(["attack:parameter-injection"], plan.candidate_paths)

    def test_choose_action_falls_back_when_llm_selects_blocked_path(self):
        registry = ToolRegistry(
            rules={
                "attack:parameter-injection": "browser",
                "attack:frontend-signature": "browser",
            }
        )
        registry.register(ScriptedTool(name="browser", responses={}))
        state = RunState(
            challenge=ChallengeDefinition(
                challenge_id="web-001",
                title="Portal",
                category="web",
                target="10.0.0.8:8080",
                entry_url="http://10.0.0.8:8080",
            ),
            current_plan=CurrentPlan(
                objective="collect evidence",
                candidate_paths=["attack:parameter-injection", "attack:frontend-signature"],
                blocked_paths=["attack:parameter-injection"],
            ),
        )
        agent = MainAgent(
            llm_client=StubLlmClient(
                [
                    '{"tool_name":"browser","scenario":"attack:parameter-injection","objective":"do it","payload":{"target":"http://10.0.0.8:8080"}}'
                ]
            )
        )

        action = agent.choose_action(state, registry)

        self.assertIsNotNone(action)
        self.assertEqual("attack:frontend-signature", action.scenario)


class AdvisorAgentLlmTests(unittest.TestCase):
    def test_review_uses_llm_json_output(self):
        state = RunState(
            attempt_history=[
                AttemptRecord(
                    round=1,
                    step=1,
                    action="attack:homepage-no-entry",
                    tool="dirscan",
                    outcome="fail",
                    evidence="empty",
                )
            ]
        )
        agent = AdvisorAgent(
            llm_client=StubLlmClient(
                [
                    '{"blocked_paths":["attack:homepage-no-entry"],"candidate_paths":["attack:parameter-injection"],"need_full_recon":false,"should_request_hint":true,"reason":"switch path"}'
                ]
            )
        )

        decision = agent.review(state)

        self.assertEqual(["attack:homepage-no-entry"], decision.blocked_paths)
        self.assertEqual(["attack:parameter-injection"], decision.candidate_paths)
        self.assertTrue(decision.should_request_hint)
        self.assertEqual("switch path", decision.reason)

    def test_review_falls_back_when_llm_returns_invalid_json(self):
        state = RunState(
            attempt_history=[
                AttemptRecord(
                    round=1,
                    step=1,
                    action="attack:homepage-no-entry",
                    tool="dirscan",
                    outcome="fail",
                    evidence="empty",
                )
            ]
        )
        agent = AdvisorAgent(llm_client=StubLlmClient(["bad-json"]))

        decision = agent.review(state)

        self.assertEqual(["attack:homepage-no-entry"], decision.blocked_paths)
        self.assertFalse(decision.need_full_recon)


if __name__ == "__main__":
    unittest.main()
