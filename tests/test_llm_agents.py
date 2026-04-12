import unittest

from penagent.agents import AdvisorAgent, MainAgent, _recent_evidence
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

    def test_build_attack_plan_maps_observation_surfaces_to_executable_paths(self):
        state = RunState(
            recon_snapshot=ReconSnapshot(attack_surfaces=["api-endpoints", "auth-surface"]),
        )
        agent = MainAgent(llm_client=StubLlmClient(["not-json"]))

        plan = agent.build_attack_plan(state)

        self.assertIn("attack:enumerate-api-surface", plan.candidate_paths)
        self.assertIn("attack:probe-auth-surface", plan.candidate_paths)
        self.assertNotIn("attack:api-endpoints", plan.candidate_paths)
        self.assertNotIn("attack:auth-surface", plan.candidate_paths)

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

    def test_choose_action_prefers_discovered_auth_endpoint(self):
        registry = ToolRegistry(rules={"attack:probe-auth-surface": "http_request"})
        registry.register(ScriptedTool(name="http_request", responses={}))
        state = RunState(
            challenge=ChallengeDefinition(
                challenge_id="web-001",
                title="Portal",
                category="web",
                target="http://10.0.0.8:8080",
                entry_url="http://10.0.0.8:8080",
            ),
            findings=[
                {"kind": "endpoint", "path": "/token", "method": "POST", "signals": ["auth"]},
            ],
            current_plan=CurrentPlan(
                objective="collect evidence",
                candidate_paths=["attack:probe-auth-surface"],
            ),
        )

        action = MainAgent().choose_action(state, registry)

        self.assertIsNotNone(action)
        self.assertEqual("http://10.0.0.8:8080/token", action.payload["target"])
        self.assertEqual("POST", action.payload["method"])

    def test_heuristic_plan_prefers_evidence_before_knowledge(self):
        class StubKnowledge:
            def __init__(self):
                self.payload_calls = 0

            def suggest_paths(self, snapshot, hint_content=None):
                return ["frontend-signature"]

            def suggest_payload_references(self, attack_path, snapshot, hint_content, top_k=3):
                self.payload_calls += 1
                return [{"source": "kb", "snippet": "payload"}]

        kb = StubKnowledge()
        agent = MainAgent(knowledge_base=kb)
        state = RunState(
            findings=[{"kind": "endpoint", "path": "/token", "signals": ["auth"], "summary": "token"}],
            recon_snapshot=ReconSnapshot(attack_surfaces=["parameter-injection"]),
        )

        plan = agent.build_attack_plan(state)

        self.assertEqual("attack:probe-auth-surface", plan.candidate_paths[0])
        self.assertIn("attack:parameter-injection", plan.candidate_paths)
        self.assertEqual(0, kb.payload_calls)

    def test_recent_evidence_includes_tool_and_scenario_labels(self):
        state = RunState(
            attempt_history=[
                AttemptRecord(
                    round=1,
                    step=1,
                    action="attack:run-shell-recon",
                    tool="kali_shell",
                    outcome="success",
                    evidence="headers and body",
                )
            ]
        )

        items = _recent_evidence(state)

        self.assertEqual(1, len(items))
        self.assertIn("tool=kali_shell", items[0])
        self.assertIn("scenario=attack:run-shell-recon", items[0])

    def test_choose_action_fetches_knowledge_only_after_recent_failure(self):
        class StubKnowledge:
            def __init__(self):
                self.payload_calls = 0

            def suggest_payload_references(self, attack_path, snapshot, hint_content, top_k=3):
                self.payload_calls += 1
                return [{"source": "kb", "snippet": "payload"}]

        registry = ToolRegistry(rules={"attack:probe-auth-surface": "http_request"})
        registry.register(ScriptedTool(name="http_request", responses={}))
        kb = StubKnowledge()
        agent = MainAgent(knowledge_base=kb)
        state = RunState(
            challenge=ChallengeDefinition(
                challenge_id="web-001",
                title="Portal",
                category="web",
                target="http://10.0.0.8:8080",
                entry_url="http://10.0.0.8:8080",
            ),
            findings=[{"kind": "endpoint", "path": "/token", "method": "POST", "signals": ["auth"]}],
            attempt_history=[
                AttemptRecord(
                    round=1,
                    step=1,
                    action="attack:probe-auth-surface",
                    tool="http_request",
                    outcome="fail",
                    evidence="bad auth",
                    reason="auth-probe-failed",
                )
            ],
            current_plan=CurrentPlan(
                objective="collect evidence",
                candidate_paths=["attack:probe-auth-surface"],
                task_graph={
                    "nodes": [
                        {
                            "node_id": "node-recon-anchor",
                            "title": "recon",
                            "kind": "recon",
                            "status": "completed",
                            "scenario": "recon:homepage",
                        },
                        {
                            "node_id": "node-1",
                            "title": "auth",
                            "kind": "exploit",
                            "status": "pending",
                            "scenario": "attack:probe-auth-surface",
                            "depends_on": ["node-recon-anchor"],
                        },
                    ]
                },
            ),
        )

        action = agent.choose_action(state, registry)

        self.assertIsNotNone(action)
        self.assertEqual(1, kb.payload_calls)
        self.assertEqual("payload", action.payload["knowledge_snippet"])

    def test_choose_action_skips_repeated_candidate_action(self):
        registry = ToolRegistry(rules={"attack:probe-auth-surface": "http_request", "attack:enumerate-api-surface": "http_request"})
        registry.register(ScriptedTool(name="http_request", responses={}))
        state = RunState(
            challenge=ChallengeDefinition(
                challenge_id="web-001",
                title="Portal",
                category="web",
                target="http://10.0.0.8:8080",
                entry_url="http://10.0.0.8:8080",
            ),
            findings=[{"kind": "endpoint", "path": "/token", "method": "POST", "signals": ["auth"]}],
            current_plan=CurrentPlan(
                objective="collect evidence",
                candidate_paths=["attack:probe-auth-surface", "attack:enumerate-api-surface"],
                recent_action_fingerprints=[
                    "attack:probe-auth-surface|POST|http://10.0.0.8:8080/token|a",
                    "attack:probe-auth-surface|POST|http://10.0.0.8:8080/token|b",
                ],
            ),
        )

        action = MainAgent().choose_action(state, registry)

        self.assertIsNotNone(action)
        self.assertEqual("attack:enumerate-api-surface", action.scenario)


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
