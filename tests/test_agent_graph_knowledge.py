import tempfile
import unittest
from pathlib import Path

from penagent.agents import MainAgent
from penagent.knowledge import RetrievalKnowledgeBase
from penagent.models import ChallengeDefinition, ReconSnapshot, RunState
from penagent.rag.build_index import build_index
from penagent.rag.rag_client import HybridRagClient
from penagent.tools import ScriptedTool, ToolRegistry


class AgentGraphKnowledgeTests(unittest.TestCase):
    def test_main_agent_plan_contains_graph_and_knowledge_refs(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            kb_dir = root / "knowledge_base"
            kb_dir.mkdir()
            (kb_dir / "sqli.md").write_text(
                "# SQL Injection\n\nTest id parameter and union-based payloads.",
                encoding="utf-8",
            )
            index_dir = root / "index"
            build_index(kb_dir, index_dir)

            knowledge = RetrievalKnowledgeBase(HybridRagClient(index_dir=index_dir))
            agent = MainAgent(knowledge_base=knowledge)
            state = RunState(
                challenge=ChallengeDefinition(
                    challenge_id="web",
                    title="demo",
                    category="web",
                    target="http://demo.local",
                    entry_url="http://demo.local",
                ),
                recon_snapshot=ReconSnapshot(attack_surfaces=["parameter-injection"]),
            )

            plan = agent.build_attack_plan(state)
            self.assertTrue(plan.task_graph)
            self.assertIn("attack:parameter-injection", plan.knowledge_refs)
            self.assertEqual([], plan.knowledge_refs["attack:parameter-injection"])

            state.current_plan = plan
            registry = ToolRegistry(rules={"attack:parameter-injection": "browser"})
            registry.register(ScriptedTool(name="browser", responses={}))
            state.attempt_history.append(
                type("Attempt", (), {
                    "round": 1,
                    "step": 1,
                    "action": "attack:parameter-injection",
                    "tool": "browser",
                    "outcome": "fail",
                    "evidence": "bad payload",
                    "reason": "hypothesis_failure",
                })()
            )
            action = agent.choose_action(state, registry)
            self.assertIsNotNone(action)
            self.assertIn("knowledge_snippet", action.payload)


if __name__ == "__main__":
    unittest.main()
