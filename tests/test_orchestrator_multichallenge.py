import unittest

from penagent.models import ChallengeDefinition, ToolResponse
from penagent.orchestrator import Orchestrator
from penagent.services import InMemoryEvidenceStore
from penagent.state import StateManager
from penagent.telemetry import TraceRecorder
from penagent.tools import ScriptedTool, ToolRegistry


class MultiChallengeClient:
    def __init__(self, challenges: list[ChallengeDefinition], accepted_flags: dict[str, set[str]]) -> None:
        self.challenges = {item.challenge_id: item for item in challenges}
        self.accepted_flags = accepted_flags
        self.got_flags = {challenge_id: set() for challenge_id in self.challenges}
        self._last_submit_detail = {}
        self._active_code = ""
        self.stopped = []

    def list_challenges(self):
        items = []
        for challenge in self.challenges.values():
            got = len(self.got_flags[challenge.challenge_id])
            total = max(len(self.accepted_flags.get(challenge.challenge_id, set())), 1)
            items.append(
                {
                    "title": challenge.title,
                    "code": challenge.challenge_id,
                    "difficulty": challenge.category,
                    "level": challenge.level or 1,
                    "total_score": challenge.total_score,
                    "total_got_score": challenge.total_got_score,
                    "flag_count": total,
                    "flag_got_count": got,
                    "hint_viewed": False,
                    "instance_status": "running",
                    "entrypoint": [challenge.target],
                }
            )
        return {"current_level": 1, "challenges": items}

    def fetch_challenge(self):
        for challenge_id, challenge in self.challenges.items():
            total = max(len(self.accepted_flags.get(challenge_id, set())), 1)
            got = len(self.got_flags[challenge_id])
            if got < total:
                self._active_code = challenge_id
                challenge.flag_count = total
                challenge.flag_got_count = got
                return challenge
        return next(iter(self.challenges.values()))

    def has_hint(self):
        return False

    def fetch_hint(self, challenge_id: str):
        return ""

    def submit_flag(self, challenge_id: str, flag: str):
        correct = flag in self.accepted_flags.get(challenge_id, set()) and flag not in self.got_flags[challenge_id]
        if correct:
            self.got_flags[challenge_id].add(flag)
        self._last_submit_detail = {
            "correct": correct,
            "flag_count": max(len(self.accepted_flags.get(challenge_id, set())), 1),
            "flag_got_count": len(self.got_flags[challenge_id]),
        }
        return correct

    def submit_flag_detail(self):
        return dict(self._last_submit_detail)

    def stop_challenge(self, challenge_id: str):
        self.stopped.append(challenge_id)


class MultiChallengeOrchestratorTests(unittest.TestCase):
    def test_orchestrator_switches_to_next_unsolved_challenge(self):
        challenge_a = ChallengeDefinition(
            challenge_id="web-a",
            title="A",
            category="web",
            target="http://a.local",
            entry_url="http://a.local",
            level=1,
        )
        challenge_b = ChallengeDefinition(
            challenge_id="web-b",
            title="B",
            category="web",
            target="http://b.local",
            entry_url="http://b.local",
            level=1,
        )
        client = MultiChallengeClient(
            challenges=[challenge_a, challenge_b],
            accepted_flags={"web-a": {"flag{a}"}, "web-b": {"flag{b}"}},
        )

        registry = ToolRegistry()
        registry.register(
            ScriptedTool(
                name="http_request",
                responses={
                    "recon:homepage": [
                        ToolResponse(success=True, evidence="a", attack_surfaces=["parameter-injection"]),
                        ToolResponse(success=True, evidence="b", attack_surfaces=["parameter-injection"]),
                    ]
                },
            )
        )
        registry.register(
            ScriptedTool(
                name="sqlmap",
                responses={
                    "attack:parameter-injection": [
                        ToolResponse(success=True, evidence="a-flag", flag="flag{a}"),
                        ToolResponse(success=True, evidence="b-flag", flag="flag{b}"),
                    ]
                },
            )
        )

        orchestrator = Orchestrator(
            challenge_client=client,
            tool_registry=registry,
            evidence_store=InMemoryEvidenceStore(),
            state_manager=StateManager(advisor_interval_steps=1),
            recorder=TraceRecorder(),
        )

        state = orchestrator.run(max_cycles=40)

        self.assertTrue(state.final_result.solved)
        self.assertEqual("flag{b}", state.final_result.flag)
        self.assertEqual(2, state.submitted_flags_count)
        self.assertEqual(["web-a", "web-b"], client.stopped)


if __name__ == "__main__":
    unittest.main()
