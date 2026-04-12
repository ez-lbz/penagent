import unittest

from penagent.models import ChallengeDefinition, ToolResponse
from penagent.orchestrator import Orchestrator
from penagent.services import InMemoryChallengeClient, InMemoryEvidenceStore
from penagent.state import StateManager
from penagent.telemetry import TraceRecorder
from penagent.tools import ScriptedTool, ToolRegistry


class OrchestratorTests(unittest.TestCase):
    def build_orchestrator(self, challenge, scripted_tools, hints=None):
        registry = ToolRegistry()
        for name, scenarios in scripted_tools.items():
            registry.register(ScriptedTool(name=name, responses=scenarios))

        client = InMemoryChallengeClient(
            challenge=challenge,
            hints=hints or [],
            accepted_flags={challenge.expected_flag},
        )
        evidence_store = InMemoryEvidenceStore()
        state_manager = StateManager(advisor_interval_steps=1)
        recorder = TraceRecorder()
        orchestrator = Orchestrator(
            challenge_client=client,
            tool_registry=registry,
            evidence_store=evidence_store,
            state_manager=state_manager,
            recorder=recorder,
        )
        return orchestrator, client, evidence_store, recorder

    def test_single_challenge_can_finish_success_flow(self):
        challenge = ChallengeDefinition(
            challenge_id="web-001",
            title="Demo Web",
            category="web",
            target="http://demo.local",
            entry_url="http://demo.local",
            known_limits=["authorized-only"],
            expected_flag="flag{demo}",
        )
        tools = {
            "http_request": {
                "recon:homepage": [
                    ToolResponse(
                        success=True,
                        evidence="首页发现可控 id 参数",
                        fingerprint_tags=["php"],
                        attack_surfaces=["parameter-injection"],
                    )
                ]
            },
            "sqlmap": {
                "attack:parameter-injection": [
                    ToolResponse(
                        success=True,
                        evidence="读取到 flag 文件",
                        flag="flag{demo}",
                    )
                ]
            },
        }
        orchestrator, client, evidence_store, recorder = self.build_orchestrator(challenge, tools)

        state = orchestrator.run(max_cycles=12)

        self.assertTrue(state.final_result.solved)
        self.assertEqual("flag{demo}", state.final_result.flag)
        self.assertFalse(state.hint_status.requested)
        self.assertEqual(["flag{demo}"], client.submissions)
        self.assertEqual(["web-001"], client.stopped_challenges)
        self.assertGreaterEqual(len(evidence_store.records), 2)
        self.assertTrue(any(event.message == "flag-accepted" for event in recorder.events))
        self.assertTrue(any(event.message == "challenge-stopped" for event in recorder.events))

    def test_hint_is_requested_after_three_failed_rounds_with_strategy(self):
        challenge = ChallengeDefinition(
            challenge_id="web-002",
            title="Hint Flow",
            category="web",
            target="http://hint.local",
            entry_url="http://hint.local",
            known_limits=["authorized-only"],
            expected_flag="flag{hint}",
        )
        tools = {
            "http_request": {
                "recon:homepage": [
                    ToolResponse(
                        success=True,
                        evidence="首页无明显入口",
                        attack_surfaces=["homepage-no-entry"],
                    )
                ]
            },
            "dirscan": {
                "attack:homepage-no-entry": [
                    ToolResponse(
                        success=False,
                        evidence="未找到有效路径",
                        reason="empty-result",
                    ),
                    ToolResponse(
                        success=False,
                        evidence="重复扫描仍无收获",
                        reason="empty-result",
                    ),
                    ToolResponse(
                        success=False,
                        evidence="第三轮仍无收获",
                        reason="empty-result",
                    ),
                ]
            },
        }
        orchestrator, client, _, recorder = self.build_orchestrator(
            challenge,
            tools,
            hints=["检查 id 参数"],
        )

        state = orchestrator.run(max_cycles=30)

        self.assertTrue(state.hint_status.requested)
        self.assertEqual("检查 id 参数", state.hint_status.content)
        self.assertEqual(1, client.hint_requests)
        self.assertTrue(any(event.message == "hint-fetched" for event in recorder.events))

    def test_multi_flag_challenge_requires_all_flags_before_success(self):
        challenge = ChallengeDefinition(
            challenge_id="web-003",
            title="Multi Flag",
            category="web",
            target="http://multi.local",
            entry_url="http://multi.local",
            known_limits=["authorized-only"],
            expected_flag="flag{part-2}",
            flag_count=2,
            flag_got_count=0,
        )
        tools = {
            "http_request": {
                "recon:homepage": [
                    ToolResponse(
                        success=True,
                        evidence="首页发现可控 id 参数",
                        attack_surfaces=["parameter-injection"],
                    ),
                    ToolResponse(
                        success=True,
                        evidence="继续探测第二个参数",
                        attack_surfaces=["parameter-injection"],
                    ),
                ]
            },
            "sqlmap": {
                "attack:parameter-injection": [
                    ToolResponse(success=True, evidence="拿到第一个 flag", flag="flag{part-1}"),
                    ToolResponse(success=True, evidence="拿到第二个 flag", flag="flag{part-2}"),
                ]
            },
        }
        orchestrator, client, _, recorder = self.build_orchestrator(challenge, tools)
        client.accepted_flags = {"flag{part-1}", "flag{part-2}"}

        state = orchestrator.run(max_cycles=20)

        self.assertTrue(state.final_result.solved)
        self.assertEqual("flag{part-2}", state.final_result.flag)
        self.assertEqual(2, state.submitted_flags_count)
        self.assertEqual(["flag{part-1}", "flag{part-2}"], client.submissions)
        self.assertTrue(any(event.message == "flag-partial-progress" for event in recorder.events))

    def test_paths_found_spawns_browser_follow_up_and_solves(self):
        challenge = ChallengeDefinition(
            challenge_id="web-004",
            title="Docs Flow",
            category="web",
            target="http://docs.local",
            entry_url="http://docs.local",
            known_limits=["authorized-only"],
            expected_flag="flag{docs}",
        )
        tools = {
            "http_request": {
                "recon:homepage": [
                    ToolResponse(success=True, evidence="首页无明显入口", attack_surfaces=["homepage-no-entry"]),
                ],
                "attack:inspect-structured-resource": [
                    ToolResponse(success=True, evidence='{"openapi":"3.0.0","flag":"flag{docs}"}', flag="flag{docs}"),
                ],
            },
            "dirscan": {
                "attack:homepage-no-entry": [
                    ToolResponse(
                        success=False,
                        evidence="http://docs.local/docs, http://docs.local/openapi.json",
                        reason="paths-found",
                    )
                ]
            },
        }
        orchestrator, client, _, recorder = self.build_orchestrator(challenge, tools)

        state = orchestrator.run(max_cycles=12)

        self.assertTrue(state.final_result.solved)
        self.assertEqual("flag{docs}", state.final_result.flag)
        self.assertTrue(any(event.message == "flag-found" for event in recorder.events))

    def test_api_surface_enumeration_can_solve_from_recon_signal(self):
        challenge = ChallengeDefinition(
            challenge_id="web-005",
            title="API Enum",
            category="web",
            target="http://api.local",
            entry_url="http://api.local",
            known_limits=["authorized-only"],
            expected_flag="flag{api}",
        )
        tools = {
            "http_request": {
                "recon:homepage": [
                    ToolResponse(success=True, evidence="首页提示 API", attack_surfaces=["api-endpoints"]),
                ],
                "attack:enumerate-api-surface": [
                    ToolResponse(
                        success=True,
                        evidence='status=200 method=GET url=http://api.local/openapi.json body={"flag":"flag{api}"}',
                        flag="flag{api}",
                        findings=[{"kind": "resource", "target": "http://api.local/openapi.json", "signals": ["api-spec"]}],
                    ),
                ],
            },
        }
        orchestrator, client, _, recorder = self.build_orchestrator(challenge, tools)

        state = orchestrator.run(max_cycles=12)

        self.assertTrue(state.final_result.solved)
        self.assertEqual("flag{api}", state.final_result.flag)
        self.assertTrue(any(event.scenario == "attack:enumerate-api-surface" for event in recorder.events))


if __name__ == "__main__":
    unittest.main()
