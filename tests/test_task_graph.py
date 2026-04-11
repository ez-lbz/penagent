import unittest

from penagent.task_graph import GraphPlanner, TaskGraph, TaskNode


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


if __name__ == "__main__":
    unittest.main()
