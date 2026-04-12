import unittest

from penagent.task_graph import GraphPlanner, TaskGraph, TaskNode
from penagent.models import ActionRequest, ChallengeDefinition, CurrentPlan, RunState, ToolResponse
from penagent.models import AdvisorDecision
from penagent.state import StateManager, _prioritize_discovered_urls


class TaskGraphTests(unittest.TestCase):
    def test_executable_nodes_follow_dependency_and_status(self):
        graph = TaskGraph(
            nodes=[
                TaskNode(node_id="n1", title="recon", kind="recon", status="completed", scenario="recon:homepage"),
                TaskNode(
                    node_id="n2",
                    title="attack",
                    kind="exploit",
                    scenario="attack:parameter-injection",
                    depends_on=["n1"],
                    priority=80,
                ),
                TaskNode(
                    node_id="n3",
                    title="later",
                    kind="post_exploit",
                    scenario="attack:multi-step-logic",
                    depends_on=["n2"],
                ),
            ]
        )

        ready = graph.executable_nodes()
        self.assertEqual(["n2"], [node.node_id for node in ready])

        graph.mark_status("n2", "completed")
        ready = graph.executable_nodes()
        self.assertEqual(["n3"], [node.node_id for node in ready])

    def test_fail_and_spawn_alternative_node(self):
        graph = TaskGraph(
            nodes=[
                TaskNode(node_id="n1", title="recon", kind="recon", status="completed", scenario="recon:homepage"),
                TaskNode(
                    node_id="n2",
                    title="attack",
                    kind="exploit",
                    scenario="attack:homepage-no-entry",
                    depends_on=["n1"],
                ),
            ]
        )
        created = graph.fail_and_spawn_alternatives(
            node_id="n2",
            reason="empty result",
            category="no_evidence",
            alternatives=[
                TaskNode(
                    node_id="n3",
                    title="alternative",
                    kind="exploit",
                    scenario="attack:parameter-injection",
                    depends_on=["n1"],
                )
            ],
        )
        self.assertEqual(["n3"], created)
        self.assertEqual("failed", graph.nodes["n2"].status)
        self.assertEqual("no_evidence", graph.nodes["n2"].failure_category)
        self.assertIn("n3", graph.nodes)

    def test_classifies_paths_found_as_asset_discovered(self):
        graph = TaskGraph(
            nodes=[TaskNode(node_id="n1", title="attack", kind="exploit", scenario="attack:homepage-no-entry")]
        )
        graph.fail_and_spawn_alternatives(
            node_id="n1",
            reason="paths-found",
            category="asset_discovered",
        )
        self.assertEqual("asset_discovered", graph.nodes["n1"].failure_category)

    def test_graph_planner_builds_recon_anchor_and_attack_nodes(self):
        planner = GraphPlanner()
        graph = planner.build_initial_graph(
            objective="test",
            candidate_paths=["attack:parameter-injection", "attack:frontend-signature"],
        )
        self.assertIn("node-recon-anchor", graph.nodes)
        ready = [node.scenario for node in graph.executable_nodes()]
        self.assertIn("attack:parameter-injection", ready)
        self.assertIn("attack:frontend-signature", ready)

    def test_state_manager_merges_existing_graph_status_when_setting_plan(self):
        manager = StateManager()
        state = RunState(
            current_plan=CurrentPlan(
                task_graph={
                    "nodes": [
                        {
                            "node_id": "node-1",
                            "title": "existing",
                            "kind": "validate",
                            "status": "failed",
                            "scenario": "attack:inspect-discovered-path",
                            "attempts": 2,
                            "failure_reason": "navigation-failed",
                            "failure_category": "environment_failure",
                            "payload": {"target": "http://target.local/docs"},
                        }
                    ]
                }
            )
        )
        incoming = CurrentPlan(
            task_graph={
                "nodes": [
                    {
                        "node_id": "node-1",
                        "title": "incoming",
                        "kind": "validate",
                        "status": "pending",
                        "scenario": "attack:inspect-discovered-path",
                        "payload": {"target": "http://target.local/docs"},
                    }
                ]
            }
        )

        manager.set_plan(state, incoming)

        merged = TaskGraph.from_dict(state.current_plan.task_graph)
        self.assertEqual("failed", merged.nodes["node-1"].status)
        self.assertEqual(2, merged.nodes["node-1"].attempts)

    def test_advance_round_preserves_graph_state_for_next_plan_merge(self):
        manager = StateManager()
        state = RunState(
            current_plan=CurrentPlan(
                objective="test",
                candidate_paths=["attack:homepage-no-entry"],
                blocked_node_ids=["node-1"],
                task_graph={
                    "nodes": [
                        {
                            "node_id": "node-1",
                            "title": "existing",
                            "kind": "validate",
                            "status": "failed",
                            "scenario": "attack:inspect-discovered-path",
                            "attempts": 2,
                        }
                    ]
                },
            )
        )

        manager.advance_round(state)

        self.assertEqual(["node-1"], state.current_plan.blocked_node_ids)
        merged = TaskGraph.from_dict(state.current_plan.task_graph)
        self.assertIn("node-1", merged.nodes)
        self.assertEqual("failed", merged.nodes["node-1"].status)

    def test_apply_advisor_blocks_single_node_not_entire_scenario(self):
        manager = StateManager()
        state = RunState(
            current_plan=CurrentPlan(
                task_graph={
                    "nodes": [
                        {
                            "node_id": "node-1",
                            "title": "a",
                            "kind": "validate",
                            "status": "pending",
                            "scenario": "attack:inspect-discovered-path",
                        },
                        {
                            "node_id": "node-2",
                            "title": "b",
                            "kind": "validate",
                            "status": "pending",
                            "scenario": "attack:inspect-discovered-path",
                        },
                    ]
                }
            )
        )

        manager.apply_advisor(state, AdvisorDecision(blocked_node_ids=["node-1"]))

        graph = TaskGraph.from_dict(state.current_plan.task_graph)
        self.assertEqual("blocked", graph.nodes["node-1"].status)
        self.assertEqual("pending", graph.nodes["node-2"].status)

    def test_successful_structured_resource_spawns_followup_endpoint_nodes(self):
        manager = StateManager()
        state = RunState(
            current_plan=CurrentPlan(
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
                            "title": "schema",
                            "kind": "validate",
                            "status": "in_progress",
                            "scenario": "attack:inspect-structured-resource",
                            "tool_name": "http_request",
                            "payload": {"target": "http://target.local/openapi.json"},
                        },
                    ]
                },
                active_node_id="node-1",
            ),
        )
        state.challenge = ChallengeDefinition(
            challenge_id="web",
            title="demo",
            category="web",
            target="http://target.local",
            entry_url="http://target.local",
        )

        manager.record_attempt(
            state,
            ActionRequest(
                tool_name="http_request",
                scenario="attack:inspect-structured-resource",
                objective="fetch schema",
                payload={"target": "http://target.local/openapi.json"},
            ),
            ToolResponse(
                success=True,
                evidence="schema",
                findings=[
                    {"kind": "resource", "target": "http://target.local/openapi.json", "signals": ["api-spec", "auth"]},
                    {"kind": "endpoint", "path": "/token", "method": "POST", "signals": ["auth"], "summary": "login endpoint"},
                ],
            ),
        )

        graph = TaskGraph.from_dict(state.current_plan.task_graph)
        followups = [node for node in graph.nodes.values() if node.scenario == "attack:probe-discovered-endpoint"]
        self.assertTrue(followups)
        self.assertEqual("http://target.local/token", followups[0].payload["target"])
        self.assertEqual("POST", followups[0].payload["method"])
        self.assertTrue(state.findings)

    def test_discovered_urls_use_generic_scoring_and_dedup(self):
        prioritized = _prioritize_discovered_urls(
            [
                "http://target.local/ping",
                "http://target.local/docs/",
                "http://target.local/openapi.json",
                "http://target.local/docs",
                "http://target.local/admin",
            ]
        )

        self.assertEqual(4, len(prioritized))
        self.assertEqual("http://target.local/openapi.json", prioritized[0])
        self.assertIn("http://target.local/docs", prioritized)
        self.assertIn("http://target.local/admin", prioritized)
        self.assertEqual("http://target.local/ping", prioritized[-1])

    def test_followup_endpoint_payload_uses_post_and_path_fill(self):
        manager = StateManager()
        state = RunState()
        state.challenge = ChallengeDefinition(
            challenge_id="web",
            title="demo",
            category="web",
            target="http://target.local",
            entry_url="http://target.local",
        )
        graph = TaskGraph(
            nodes=[TaskNode(node_id="node-recon-anchor", title="recon", kind="recon", status="completed", scenario="recon:homepage")]
        )

        nodes = manager._build_followup_nodes_from_findings(
            state,
            graph,
            [
                {
                    "kind": "endpoint",
                    "path": "/company/{company_id}/jobs",
                    "method": "POST",
                    "requires_body": True,
                    "signals": ["auth"],
                }
            ],
        )

        self.assertTrue(nodes)
        self.assertEqual("http://target.local/company/1/jobs", nodes[0].payload["target"])
        self.assertEqual("POST", nodes[0].payload["method"])
        self.assertIn("json", nodes[0].payload)

    def test_shell_success_does_not_spawn_followup_nodes(self):
        manager = StateManager()
        state = RunState(
            current_plan=CurrentPlan(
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
                            "title": "shell",
                            "kind": "recon",
                            "status": "in_progress",
                            "scenario": "attack:run-shell-recon",
                            "tool_name": "kali_shell",
                            "payload": {"target": "http://target.local"},
                        },
                    ]
                },
                active_node_id="node-1",
            ),
        )
        state.challenge = ChallengeDefinition(
            challenge_id="web",
            title="demo",
            category="web",
            target="http://target.local",
            entry_url="http://target.local",
        )

        manager.record_attempt(
            state,
            ActionRequest(
                tool_name="kali_shell",
                scenario="attack:run-shell-recon",
                objective="recon",
                payload={"target": "http://target.local"},
            ),
            ToolResponse(success=True, evidence="shell output", findings=[]),
        )

        graph = TaskGraph.from_dict(state.current_plan.task_graph)
        self.assertEqual(2, len(graph.nodes))

    def test_record_attempt_tracks_recent_action_fingerprint(self):
        manager = StateManager()
        state = RunState(current_plan=CurrentPlan())

        manager.record_attempt(
            state,
            ActionRequest(
                tool_name="http_request",
                scenario="attack:probe-auth-surface",
                objective="probe",
                payload={"target": "http://target.local/token", "method": "POST"},
            ),
            ToolResponse(success=True, evidence="status=200 access_token=abc", findings=[]),
        )

        self.assertTrue(state.current_plan.recent_action_fingerprints)
        self.assertIn("attack:probe-auth-surface|POST|http://target.local/token|", state.current_plan.recent_action_fingerprints[0])


if __name__ == "__main__":
    unittest.main()
