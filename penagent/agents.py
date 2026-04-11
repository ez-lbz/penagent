from __future__ import annotations

import json
from typing import Any

from penagent.knowledge import HeuristicKnowledgeBase, RetrievalKnowledgeBase
from penagent.models import ActionRequest, AdvisorDecision, CurrentPlan, RunState
from penagent.task_graph import GraphPlanner, TaskGraph, classify_failure


def _decode_json_object(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        if start < 0:
            raise ValueError("missing json object")
        value, _ = json.JSONDecoder().raw_decode(text[start:])
    if not isinstance(value, dict):
        raise ValueError("json object required")
    return value


def _system_prompt(role: str) -> str:
    return (
        f"You are {role} in an authorized CTF penetration system. "
        "Return exactly one JSON object. Do not use markdown. "
        "Do not invent flags, pages, or tool results."
    )


class MainAgent:
    def __init__(self, knowledge_base: RetrievalKnowledgeBase | HeuristicKnowledgeBase | None = None, llm_client=None) -> None:
        self.knowledge_base = knowledge_base or RetrievalKnowledgeBase.auto()
        self.llm_client = llm_client
        self.graph_planner = GraphPlanner()

    def build_recon_request(self, state: RunState) -> ActionRequest:
        challenge = state.challenge
        if challenge is None:
            raise ValueError("challenge must be loaded before recon")

        if self.llm_client is not None:
            try:
                payload = _decode_json_object(
                    self.llm_client.chat(
                        system_prompt=_system_prompt("main-agent"),
                        user_prompt=json.dumps(
                            {
                                "task": "build_recon_request",
                                "allowed_tool_names": ["browser"],
                                "allowed_scenarios": ["recon:homepage"],
                                "target": self._resolve_target(challenge.entry_url, challenge.target),
                            },
                            ensure_ascii=False,
                        ),
                    )
                )
                return self._coerce_recon_request(payload)
            except Exception:
                pass

        return self._heuristic_recon_request(state)

    def build_attack_plan(self, state: RunState) -> CurrentPlan:
        if self.llm_client is not None:
            try:
                payload = _decode_json_object(
                    self.llm_client.chat(
                        system_prompt=_system_prompt("main-agent"),
                        user_prompt=json.dumps(
                            {
                                "task": "build_attack_plan",
                                "recon_snapshot": {
                                    "attack_surfaces": state.recon_snapshot.attack_surfaces,
                                    "fingerprint_tags": state.recon_snapshot.fingerprint_tags,
                                },
                                "hint": state.hint_status.content,
                            },
                            ensure_ascii=False,
                        ),
                    )
                )
                candidate_paths = [
                    str(item)
                    for item in payload.get("candidate_paths", [])
                    if isinstance(item, str) and item.startswith("attack:")
                ]
                if not candidate_paths:
                    raise ValueError("empty candidate_paths")
                return self._build_plan_from_paths(
                    state=state,
                    candidate_paths=candidate_paths,
                    objective=str(payload.get("objective") or "获取可验证证据并尝试提交 flag"),
                )
            except Exception:
                pass

        return self._heuristic_attack_plan(state)

    def choose_action(self, state: RunState, tool_registry) -> ActionRequest | None:
        if state.challenge is None:
            return None

        if self.llm_client is not None:
            try:
                payload = _decode_json_object(
                    self.llm_client.chat(
                        system_prompt=_system_prompt("main-agent"),
                        user_prompt=json.dumps(
                            {
                                "task": "choose_action",
                                "target": self._resolve_target(state.challenge.entry_url, state.challenge.target),
                                "objective": state.current_plan.objective,
                                "candidate_paths": state.current_plan.candidate_paths,
                                "blocked_paths": state.current_plan.blocked_paths,
                            },
                            ensure_ascii=False,
                        ),
                    )
                )
                action = self._coerce_action_choice(payload, state, tool_registry)
                graph = TaskGraph.from_dict(state.current_plan.task_graph)
                for node in graph.executable_nodes():
                    if node.scenario != action.scenario:
                        continue
                    graph.mark_status(node.node_id, "in_progress")
                    state.current_plan.task_graph = graph.to_dict()
                    state.current_plan.active_node_id = node.node_id
                    break
                return action
            except Exception:
                pass

        return self._heuristic_choose_action(state, tool_registry)

    def has_available_actions(self, state: RunState, tool_registry) -> bool:
        graph = TaskGraph.from_dict(state.current_plan.task_graph)
        if graph.nodes:
            for node in graph.executable_nodes():
                if node.tool_name or tool_registry.recommend_tool(node.scenario):
                    return True
        for scenario in state.current_plan.candidate_paths:
            if scenario in state.current_plan.blocked_paths:
                continue
            if tool_registry.recommend_tool(scenario):
                return True
        return False

    def _heuristic_recon_request(self, state: RunState) -> ActionRequest:
        challenge = state.challenge
        if challenge is None:
            raise ValueError("challenge must be loaded before recon")

        target = self._resolve_target(challenge.entry_url, challenge.target)
        return ActionRequest(
            tool_name="browser",
            scenario="recon:homepage",
            objective="收集首页特征并建立首轮攻击面",
            payload={"target": target},
        )

    def _heuristic_attack_plan(self, state: RunState) -> CurrentPlan:
        suggestions = self.knowledge_base.suggest_paths(
            snapshot=state.recon_snapshot,
            hint_content=state.hint_status.content,
        )
        candidate_paths = [f"attack:{item}" for item in suggestions]
        return self._build_plan_from_paths(
            state=state,
            candidate_paths=candidate_paths,
            objective="获取可验证证据并尝试提交 flag",
        )

    def _build_plan_from_paths(self, state: RunState, candidate_paths: list[str], objective: str) -> CurrentPlan:
        graph = self.graph_planner.build_initial_graph(
            objective=objective,
            candidate_paths=candidate_paths,
            zone_id=state.zone_id,
            stage_id=state.stage_id,
        )
        knowledge_refs: dict[str, list[dict[str, object]]] = {}
        for path in candidate_paths:
            if hasattr(self.knowledge_base, "suggest_payload_references"):
                knowledge_refs[path] = self.knowledge_base.suggest_payload_references(
                    attack_path=path,
                    snapshot=state.recon_snapshot,
                    hint_content=state.hint_status.content,
                    top_k=3,
                )
            else:
                knowledge_refs[path] = []
        for node in graph.nodes.values():
            refs = knowledge_refs.get(node.scenario, [])
            node.knowledge_refs = [str(item.get("source") or "") for item in refs if isinstance(item, dict)]
        return CurrentPlan(
            objective=objective,
            candidate_paths=candidate_paths,
            task_graph=graph.to_dict(),
            knowledge_refs=knowledge_refs,
        )

    def _heuristic_choose_action(self, state: RunState, tool_registry) -> ActionRequest | None:
        if state.challenge is None:
            return None
        target = self._resolve_target(state.challenge.entry_url, state.challenge.target)
        graph = TaskGraph.from_dict(state.current_plan.task_graph)
        if graph.nodes:
            for node in graph.executable_nodes():
                tool_name = node.tool_name or tool_registry.recommend_tool(node.scenario)
                if tool_name is None:
                    graph.mark_status(node.node_id, "blocked", reason="tool-not-available", category="tool_failure")
                    continue
                graph.mark_status(node.node_id, "in_progress")
                state.current_plan.task_graph = graph.to_dict()
                state.current_plan.active_node_id = node.node_id
                knowledge_hits = state.current_plan.knowledge_refs.get(node.scenario, [])
                payload = {"target": target, **node.payload}
                if knowledge_hits:
                    payload["knowledge_snippet"] = str(knowledge_hits[0].get("snippet") or "")
                    payload["knowledge_source"] = str(knowledge_hits[0].get("source") or "")
                return ActionRequest(
                    tool_name=tool_name,
                    scenario=node.scenario,
                    objective=node.objective or state.current_plan.objective,
                    payload=payload,
                )

        for scenario in state.current_plan.candidate_paths:
            if scenario in state.current_plan.blocked_paths:
                continue
            tool_name = tool_registry.recommend_tool(scenario)
            if tool_name is None:
                continue
            return ActionRequest(
                tool_name=tool_name,
                scenario=scenario,
                objective=state.current_plan.objective,
                payload={"target": target},
            )
        return None

    def _coerce_recon_request(self, payload: dict[str, Any]) -> ActionRequest:
        if payload.get("tool_name") != "browser" or payload.get("scenario") != "recon:homepage":
            raise ValueError("invalid recon request")
        payload_data = payload.get("payload")
        if not isinstance(payload_data, dict):
            raise ValueError("missing payload")
        target = payload_data.get("target")
        if not isinstance(target, str) or not target:
            raise ValueError("missing target")
        return ActionRequest(
            tool_name="browser",
            scenario="recon:homepage",
            objective=str(payload.get("objective") or "收集首页特征并建立首轮攻击面"),
            payload={"target": target},
        )

    def _coerce_action_choice(self, payload: dict[str, Any], state: RunState, tool_registry) -> ActionRequest:
        scenario = str(payload.get("scenario") or "")
        if scenario in state.current_plan.blocked_paths:
            raise ValueError("blocked path")
        if scenario not in state.current_plan.candidate_paths:
            raise ValueError("unknown path")
        tool_name = tool_registry.recommend_tool(scenario)
        if tool_name is None:
            raise ValueError("tool not registered")
        target = self._resolve_target(state.challenge.entry_url, state.challenge.target)
        return ActionRequest(
            tool_name=tool_name,
            scenario=scenario,
            objective=str(payload.get("objective") or state.current_plan.objective),
            payload={"target": target},
        )

    def _resolve_target(self, entry_url: str, target: str) -> str:
        return entry_url or target


class AdvisorAgent:
    def __init__(self, llm_client=None, knowledge_base: RetrievalKnowledgeBase | None = None) -> None:
        self.llm_client = llm_client
        self.knowledge_base = knowledge_base or RetrievalKnowledgeBase.auto()

    def review(self, state: RunState) -> AdvisorDecision:
        if not state.attempt_history:
            return AdvisorDecision(reason="当前无可复盘动作")

        if self.llm_client is not None:
            try:
                payload = _decode_json_object(
                    self.llm_client.chat(
                        system_prompt=_system_prompt("advisor-agent"),
                        user_prompt=json.dumps(
                            {
                                "task": "review",
                                "attempt_history": [
                                    {
                                        "action": item.action,
                                        "tool": item.tool,
                                        "outcome": item.outcome,
                                        "reason": item.reason,
                                    }
                                    for item in state.attempt_history[-3:]
                                ],
                                "hint_requested": state.hint_status.requested,
                                "round_index": state.round_index,
                            },
                            ensure_ascii=False,
                        ),
                    )
                )
                blocked_paths = [str(item) for item in payload.get("blocked_paths", []) if isinstance(item, str)]
                candidate_paths = [str(item) for item in payload.get("candidate_paths", []) if isinstance(item, str)]
                need_full_recon = payload.get("need_full_recon")
                should_request_hint = payload.get("should_request_hint")
                if not isinstance(need_full_recon, bool) or not isinstance(should_request_hint, bool):
                    raise ValueError("invalid review flags")
                return AdvisorDecision(
                    blocked_paths=blocked_paths,
                    candidate_paths=candidate_paths,
                    need_full_recon=need_full_recon,
                    should_request_hint=should_request_hint,
                    reason=str(payload.get("reason") or "advisor review completed"),
                )
            except Exception:
                pass

        return self._heuristic_review(state)

    def _heuristic_review(self, state: RunState) -> AdvisorDecision:
        last_attempt = state.attempt_history[-1]
        blocked_paths = [last_attempt.action] if last_attempt.outcome == "fail" else []
        recent_actions = [item.action for item in state.attempt_history[-2:]]
        repeated = len(recent_actions) == 2 and recent_actions[0] == recent_actions[1]
        reason = "最近两次动作重复失败，建议换路" if repeated else "冻结最近失败路径，避免同轮重复尝试"
        candidate_paths: list[str] = []
        if last_attempt.outcome == "fail":
            category = classify_failure(last_attempt.reason, last_attempt.evidence)
            if category in {"no_evidence", "hypothesis_failure", "path_repeated"}:
                suggestions = self.knowledge_base.suggest_paths(
                    snapshot=state.recon_snapshot,
                    hint_content=state.hint_status.content,
                )
                candidate_paths = [
                    f"attack:{item}" for item in suggestions if f"attack:{item}" != last_attempt.action
                ][:2]
        return AdvisorDecision(
            blocked_paths=blocked_paths,
            candidate_paths=candidate_paths,
            need_full_recon=False,
            reason=reason,
        )
