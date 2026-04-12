from __future__ import annotations

from penagent.agents import AdvisorAgent, MainAgent
from penagent.knowledge import RetrievalKnowledgeBase
from penagent.models import Phase, RunState
from penagent.telemetry import TraceRecorder


class Orchestrator:
    def __init__(
        self,
        challenge_client,
        tool_registry,
        evidence_store,
        state_manager,
        main_agent: MainAgent | None = None,
        advisor_agent: AdvisorAgent | None = None,
        recorder: TraceRecorder | None = None,
    ) -> None:
        self.challenge_client = challenge_client
        self.tool_registry = tool_registry
        self.evidence_store = evidence_store
        self.state_manager = state_manager
        self.main_agent = main_agent or MainAgent(RetrievalKnowledgeBase.auto())
        self.advisor_agent = advisor_agent or AdvisorAgent()
        self.recorder = recorder or TraceRecorder()

    def run(self, max_cycles: int = 50) -> RunState:
        state = self.state_manager.create_state()
        self._record(state, "run-start", metadata={"max_cycles": str(max_cycles)})
        for _ in range(max_cycles):
            if state.phase == Phase.STOPPED:
                return state
            if state.phase == Phase.SUCCESS:
                if self._switch_to_next_challenge_if_available(state):
                    continue
                return state
            self._advance(state)

        state.phase = Phase.STOPPED
        self._record(state, "max-cycles-reached", outcome="stopped")
        return state

    def _advance(self, state: RunState) -> None:
        handlers = {
            Phase.FETCH_CHALLENGE: self._fetch_challenge,
            Phase.RECON: self._run_recon,
            Phase.ATTACK_PLAN: self._plan_attack,
            Phase.EXECUTE_STEP: self._execute_step,
            Phase.EVALUATE: self._evaluate,
            Phase.ADVISOR_REVIEW: self._advisor_review,
            Phase.FETCH_HINT: self._fetch_hint,
            Phase.NEXT_ROUND: self._next_round,
        }
        handler = handlers.get(state.phase)
        if handler is None:
            state.phase = Phase.STOPPED
            self._record(state, "unknown-phase", outcome="stopped")
            return
        handler(state)

    def _fetch_challenge(self, state: RunState) -> None:
        challenge = self.challenge_client.fetch_challenge()
        self.state_manager.attach_challenge(state, challenge)
        self.evidence_store.save(
            phase=Phase.FETCH_CHALLENGE.value,
            tool="challenge_client",
            summary=f"challenge loaded {challenge.challenge_id}",
            metadata={"target": challenge.target or challenge.entry_url},
        )
        self._record(
            state,
            "challenge-loaded",
            tool="challenge_client",
            outcome="success",
            metadata={"challenge_id": challenge.challenge_id},
        )

    def _run_recon(self, state: RunState) -> None:
        request = self.main_agent.build_recon_request(state)
        response = self.tool_registry.execute(request)
        self.evidence_store.save(
            phase=Phase.RECON.value,
            tool=request.tool_name,
            summary=response.evidence,
            metadata={"scenario": request.scenario},
        )
        self.state_manager.apply_recon(state, response)
        self._record(
            state,
            "recon-finished",
            tool=request.tool_name,
            scenario=request.scenario,
            outcome="success" if response.success else "fail",
        )

    def _plan_attack(self, state: RunState) -> None:
        plan = self.main_agent.build_attack_plan(state)
        self.state_manager.set_plan(state, plan)
        self._record(
            state,
            "attack-plan-built",
            outcome="success",
            metadata={"candidate_count": str(len(plan.candidate_paths))},
        )

    def _execute_step(self, state: RunState) -> None:
        action = self.main_agent.choose_action(state, self.tool_registry)
        if action is None:
            state.phase = Phase.NEXT_ROUND
            self._record(state, "no-available-action", outcome="fail")
            return

        self._record(
            state,
            "step-selected",
            tool=action.tool_name,
            scenario=action.scenario,
            outcome="next",
            metadata={"target": action.payload.get("target", "")},
        )

        response = self.tool_registry.execute(action)
        self.evidence_store.save(
            phase=Phase.EXECUTE_STEP.value,
            tool=action.tool_name,
            summary=response.evidence,
            metadata={"scenario": action.scenario},
        )
        self.state_manager.record_attempt(state, action, response)
        self._record(
            state,
            "step-executed",
            tool=action.tool_name,
            scenario=action.scenario,
            outcome="success" if response.success else "fail",
            metadata={
                "reason": response.reason,
                "evidence": response.evidence[:160],
            },
        )
        if response.flag:
            self._record(
                state,
                "flag-found",
                tool=action.tool_name,
                scenario=action.scenario,
                outcome="success",
                metadata={"flag": response.flag},
            )

    def _evaluate(self, state: RunState) -> None:
        response = state.last_response
        if response is None:
            state.phase = Phase.NEXT_ROUND
            self._record(state, "evaluate-without-response", outcome="fail")
            return
        if response.flag:
            self._submit_flag(state, response.flag)
            return
        if self.state_manager.should_consult_advisor(state):
            state.phase = Phase.ADVISOR_REVIEW
            self._record(state, "advisor-triggered", outcome="next")
            return
        if self.main_agent.has_available_actions(state, self.tool_registry):
            state.phase = Phase.EXECUTE_STEP
            self._record(state, "continue-execution", outcome="next")
            return
        state.phase = Phase.NEXT_ROUND
        self._record(state, "round-marked-failed", outcome="fail")

    def _submit_flag(self, state: RunState, flag: str) -> None:
        challenge = state.challenge
        if challenge is None:
            state.phase = Phase.STOPPED
            self._record(state, "missing-challenge", outcome="stopped")
            return

        accepted = self.challenge_client.submit_flag(challenge.challenge_id, flag)
        detail_getter = getattr(self.challenge_client, "submit_flag_detail", None)
        submit_detail = detail_getter() if callable(detail_getter) else {}
        flag_count = int(submit_detail.get("flag_count", challenge.flag_count or 1) or 1)
        flag_got_count = int(submit_detail.get("flag_got_count", challenge.flag_got_count or 0) or 0)
        challenge.flag_count = flag_count
        challenge.flag_got_count = flag_got_count
        summary = "flag accepted" if accepted else "flag rejected"
        self.evidence_store.save(
            phase=Phase.EVALUATE.value,
            tool="challenge_client",
            summary=summary,
            metadata={
                "flag": flag,
                "flag_count": str(flag_count),
                "flag_got_count": str(flag_got_count),
            },
        )
        if accepted:
            self.state_manager.record_flag_accepted(state, flag)
            self._record(state, "flag-accepted", tool="challenge_client", outcome="success")
            self._record(
                state,
                "flag-submit-result",
                tool="challenge_client",
                outcome="success",
                metadata={
                    "flag": flag,
                    "flag_count": str(flag_count),
                    "flag_got_count": str(flag_got_count),
                },
            )
            challenge_completed = flag_got_count >= max(flag_count, 1)
            if challenge_completed:
                self.state_manager.mark_success(state, flag)
                self._try_stop_challenge(state, challenge.challenge_id)
            else:
                state.phase = Phase.ATTACK_PLAN
                self._record(
                    state,
                    "flag-partial-progress",
                    tool="challenge_client",
                    outcome="next",
                    metadata={
                        "flag_count": str(flag_count),
                        "flag_got_count": str(flag_got_count),
                    },
                )
            return
        state.phase = Phase.NEXT_ROUND
        self._record(state, "flag-rejected", tool="challenge_client", outcome="fail")

    def _advisor_review(self, state: RunState) -> None:
        decision = self.advisor_agent.review(state)
        self.evidence_store.save(
            phase=Phase.ADVISOR_REVIEW.value,
            tool="advisor_agent",
            summary=decision.reason or "advisor review completed",
        )
        self.state_manager.apply_advisor(state, decision)
        self._record(state, "advisor-reviewed", tool="advisor_agent", outcome="success")
        if decision.should_request_hint and not state.hint_status.requested and self.challenge_client.has_hint():
            state.phase = Phase.FETCH_HINT
            self._record(state, "advisor-requested-hint", tool="advisor_agent", outcome="next")
            return
        if self.main_agent.has_available_actions(state, self.tool_registry):
            state.phase = Phase.EXECUTE_STEP
            self._record(state, "advisor-continue", tool="advisor_agent", outcome="next")
            return
        state.phase = Phase.NEXT_ROUND
        self._record(state, "advisor-end-round", tool="advisor_agent", outcome="next")

    def _fetch_hint(self, state: RunState) -> None:
        challenge = state.challenge
        if challenge is None:
            state.phase = Phase.STOPPED
            self._record(state, "missing-challenge", outcome="stopped")
            return

        hint = self.challenge_client.fetch_hint(challenge.challenge_id)
        self.state_manager.apply_hint(state, hint)
        self.evidence_store.save(
            phase=Phase.FETCH_HINT.value,
            tool="challenge_client",
            summary=hint or "empty hint",
        )
        state.phase = Phase.ATTACK_PLAN
        self._record(
            state,
            "hint-fetched",
            tool="challenge_client",
            outcome="success",
            metadata={"has_hint": "1" if bool(hint) else "0"},
        )

    def _next_round(self, state: RunState) -> None:
        self.state_manager.advance_round(state)
        if (
            self.state_manager.should_auto_request_hint(state)
            and not state.hint_status.requested
            and self.challenge_client.has_hint()
        ):
            state.phase = Phase.FETCH_HINT
            self._record(
                state,
                "threshold-hit-fetch-hint",
                tool="state_manager",
                outcome="next",
            )
            return
        state.phase = Phase.RECON if state.need_full_recon else Phase.ATTACK_PLAN
        next_phase = "recon" if state.need_full_recon else "attack_plan"
        self._record(
            state,
            "next-round-started",
            tool="state_manager",
            outcome="next",
            metadata={"next_phase": next_phase},
        )

    def _switch_to_next_challenge_if_available(self, state: RunState) -> bool:
        lister = getattr(self.challenge_client, "list_challenges", None)
        if not callable(lister):
            return False
        try:
            payload = lister()
        except Exception:
            return False
        challenges = payload.get("challenges") if isinstance(payload, dict) else None
        if not isinstance(challenges, list):
            return False
        unsolved = [
            item
            for item in challenges
            if int(item.get("flag_got_count", 0) or 0) < int(item.get("flag_count", 0) or 0)
        ]
        if not unsolved:
            return False
        try:
            next_challenge = self.challenge_client.fetch_challenge()
        except Exception:
            return False
        if state.challenge and next_challenge.challenge_id == state.challenge.challenge_id:
            return False
        self.state_manager.switch_to_challenge(state, next_challenge)
        self._record(
            state,
            "challenge-switched",
            tool="challenge_client",
            outcome="next",
            metadata={"challenge_id": next_challenge.challenge_id},
        )
        return True

    def _try_stop_challenge(self, state: RunState, challenge_id: str) -> None:
        stop_handler = getattr(self.challenge_client, "stop_challenge", None)
        if not callable(stop_handler):
            return

        try:
            stop_handler(challenge_id)
        except Exception as exc:  # pragma: no cover - defensive path
            self.evidence_store.save(
                phase=Phase.SUCCESS.value,
                tool="challenge_client",
                summary=f"challenge stop failed: {exc}",
                metadata={"challenge_id": challenge_id},
            )
            self._record(
                state,
                "challenge-stop-failed",
                tool="challenge_client",
                outcome="fail",
                metadata={"challenge_id": challenge_id},
            )
            return

        self.evidence_store.save(
            phase=Phase.SUCCESS.value,
            tool="challenge_client",
            summary="challenge instance stopped",
            metadata={"challenge_id": challenge_id},
        )
        self._record(
            state,
            "challenge-stopped",
            tool="challenge_client",
            outcome="success",
            metadata={"challenge_id": challenge_id},
        )

    def _record(
        self,
        state: RunState,
        message: str,
        tool: str = "",
        scenario: str = "",
        outcome: str = "",
        metadata: dict[str, str] | None = None,
    ) -> None:
        self.recorder.record(
            state=state,
            message=message,
            tool=tool,
            scenario=scenario,
            outcome=outcome,
            metadata=metadata,
        )
