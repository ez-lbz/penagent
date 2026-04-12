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
                                "allowed_tool_names": ["http_request", "browser"],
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
                                "findings": _summarize_findings(state.findings),
                                "recent_evidence": _recent_evidence(state),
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
                                "findings": _summarize_findings(state.findings),
                                "executable_nodes": _summarize_executable_nodes(state),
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
            tool_name="http_request",
            scenario="recon:homepage",
            objective="收集首页特征并建立首轮攻击面",
            payload={"target": target},
        )

    def _heuristic_attack_plan(self, state: RunState) -> CurrentPlan:
        evidence_suggestions = _suggest_paths_from_findings(state.findings)
        evidence_suggestions.extend(_suggest_paths_from_snapshot(state.recon_snapshot, state.hint_status.content))
        suggestions = _dedupe_paths(evidence_suggestions)
        if len(suggestions) < 2:
            suggestions.extend(
                item for item in self.knowledge_base.suggest_paths(
                    snapshot=state.recon_snapshot,
                    hint_content=state.hint_status.content,
                )
                if item not in suggestions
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
        knowledge_refs: dict[str, list[dict[str, object]]] = {path: [] for path in candidate_paths}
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
                payload = _prepare_payload_for_scenario(
                    node.scenario,
                    target=target,
                    existing=_augment_payload_with_findings(node.payload, state.findings),
                )
                knowledge_hits = _resolve_knowledge_hits(self.knowledge_base, state, node.scenario)
                if knowledge_hits:
                    state.current_plan.knowledge_refs[node.scenario] = knowledge_hits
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
            payload = _prepare_payload_for_scenario(
                scenario,
                target=target,
                existing=_augment_payload_with_findings({}, state.findings),
            )
            if _is_repeated_candidate_action(state, scenario, payload):
                continue
            return ActionRequest(
                tool_name=tool_name,
                scenario=scenario,
                objective=state.current_plan.objective,
                payload=payload,
            )
        return None

    def _coerce_recon_request(self, payload: dict[str, Any]) -> ActionRequest:
        if payload.get("tool_name") not in {"http_request", "browser"} or payload.get("scenario") != "recon:homepage":
            raise ValueError("invalid recon request")
        payload_data = payload.get("payload")
        if not isinstance(payload_data, dict):
            raise ValueError("missing payload")
        target = payload_data.get("target")
        if not isinstance(target, str) or not target:
            raise ValueError("missing target")
        return ActionRequest(
            tool_name=str(payload.get("tool_name") or "http_request"),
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
            payload=_prepare_payload_for_scenario(
                scenario,
                target=target,
                existing=_augment_payload_with_findings({}, state.findings),
            ),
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
                                "findings": _summarize_findings(state.findings),
                                "hint_requested": state.hint_status.requested,
                                "round_index": state.round_index,
                            },
                            ensure_ascii=False,
                        ),
                    )
                )
                blocked_paths = [str(item) for item in payload.get("blocked_paths", []) if isinstance(item, str)]
                blocked_node_ids = [str(item) for item in payload.get("blocked_node_ids", []) if isinstance(item, str)]
                candidate_paths = [str(item) for item in payload.get("candidate_paths", []) if isinstance(item, str)]
                need_full_recon = payload.get("need_full_recon")
                should_request_hint = payload.get("should_request_hint")
                if not isinstance(need_full_recon, bool) or not isinstance(should_request_hint, bool):
                    raise ValueError("invalid review flags")
                return AdvisorDecision(
                    blocked_paths=blocked_paths,
                    blocked_node_ids=blocked_node_ids,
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
        blocked_paths = [last_attempt.action] if last_attempt.outcome == "fail" and not last_attempt.node_id else []
        blocked_node_ids = [last_attempt.node_id] if last_attempt.outcome == "fail" and last_attempt.node_id else []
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
                suggestions.extend(_suggest_paths_from_findings(state.findings))
                candidate_paths = [
                    f"attack:{item}" for item in suggestions if f"attack:{item}" != last_attempt.action
                ][:2]
        return AdvisorDecision(
            blocked_paths=blocked_paths,
            blocked_node_ids=blocked_node_ids,
            candidate_paths=candidate_paths,
            need_full_recon=False,
            reason=reason,
        )


def _summarize_findings(findings: list[dict[str, object]], limit: int = 8) -> list[dict[str, object]]:
    summarized: list[dict[str, object]] = []
    for finding in findings[:limit]:
        if not isinstance(finding, dict):
            continue
        item = {
            "kind": finding.get("kind", ""),
            "target": finding.get("target", ""),
            "path": finding.get("path", ""),
            "signals": list(finding.get("signals") or []),
            "summary": finding.get("summary", ""),
        }
        summarized.append(item)
    return summarized


def _recent_evidence(state: RunState, limit: int = 3) -> list[str]:
    items: list[str] = []
    for item in state.attempt_history[-limit:]:
        snippet = item.evidence[:180]
        items.append(
            f"tool={item.tool or 'unknown'} scenario={item.action or 'unknown'} outcome={item.outcome or 'unknown'} evidence={snippet}"
        )
    return items


def _summarize_executable_nodes(state: RunState) -> list[dict[str, object]]:
    graph = TaskGraph.from_dict(state.current_plan.task_graph)
    return [
        {
            "node_id": node.node_id,
            "scenario": node.scenario,
            "tool_name": node.tool_name,
            "target": node.payload.get("target", ""),
            "priority": node.priority,
        }
        for node in graph.executable_nodes()[:6]
    ]


def _suggest_paths_from_findings(findings: list[dict[str, object]]) -> list[str]:
    suggestions: list[str] = []
    joined = " ".join(
        " ".join(
            [
                str(item.get("kind") or ""),
                str(item.get("target") or item.get("path") or ""),
                " ".join(str(signal) for signal in list(item.get("signals") or [])),
                str(item.get("summary") or ""),
            ]
        )
        for item in findings
        if isinstance(item, dict)
    ).lower()
    if any(token in joined for token in ("auth", "token", "login")):
        suggestions.append("probe-auth-surface")
    if any(token in joined for token in ("api-spec", "api-endpoints", "openapi", "swagger", "graphql")):
        suggestions.append("enumerate-api-surface")
    if any(token in joined for token in ("admin", "debug", "console")):
        suggestions.append("inspect-admin-surface")
    if any(token in joined for token in ("upload", "multipart", "avatar", "image")):
        suggestions.append("execute-python-poc")
    if any(token in joined for token in ("endpoint", "resource")):
        suggestions.append("run-shell-recon")
    deduped: list[str] = []
    for item in suggestions:
        if item not in deduped:
            deduped.append(item)
    return deduped


def _suggest_paths_from_snapshot(snapshot, hint_content: str | None) -> list[str]:
    suggestions: list[str] = []
    hint = (hint_content or "").lower()
    if "id" in hint or "参数" in hint or "注入" in hint:
        suggestions.append("parameter-injection")
    if "签名" in hint or "加密" in hint:
        suggestions.append("frontend-signature")
    for surface in snapshot.attack_surfaces:
        suggestions.extend(_map_surface_to_path_hints(surface))
    if not suggestions:
        suggestions.append("homepage-no-entry")
    return _dedupe_paths(suggestions)


def _map_surface_to_path_hints(surface: str) -> list[str]:
    normalized = (surface or "").strip().lower()
    mapping = {
        "parameter-injection": ["parameter-injection"],
        "frontend-signature": ["frontend-signature"],
        "homepage-no-entry": ["homepage-no-entry"],
        "api-schema": ["enumerate-api-surface"],
        "api-endpoints": ["enumerate-api-surface", "run-shell-recon"],
        "auth-surface": ["probe-auth-surface"],
        "authenticated-http": ["probe-auth-surface"],
        "graphql": ["enumerate-api-surface"],
        "admin": ["inspect-admin-surface"],
        "debug": ["inspect-admin-surface"],
        "upload": ["execute-python-poc", "fuzz-content-surface"],
    }
    return list(mapping.get(normalized, []))


def _dedupe_paths(values: list[str]) -> list[str]:
    ordered: list[str] = []
    for value in values:
        if value and value not in ordered:
            ordered.append(value)
    return ordered


def _should_attach_knowledge_refs(path: str, state: RunState) -> bool:
    if state.findings and not state.attempt_history:
        return False
    recent_failures = [item for item in state.attempt_history[-2:] if item.outcome == "fail"]
    if state.findings and not recent_failures:
        return False
    return True


def _resolve_knowledge_hits(knowledge_base, state: RunState, scenario: str) -> list[dict[str, object]]:
    existing = state.current_plan.knowledge_refs.get(scenario, [])
    if existing:
        return existing
    if not hasattr(knowledge_base, "suggest_payload_references"):
        return []
    if not _should_attach_knowledge_refs(scenario, state):
        return []
    return knowledge_base.suggest_payload_references(
        attack_path=scenario,
        snapshot=state.recon_snapshot,
        hint_content=state.hint_status.content,
        top_k=3,
    )


def _is_repeated_candidate_action(state: RunState, scenario: str, payload: dict[str, object]) -> bool:
    target = str(payload.get("target") or "")
    method = str(payload.get("method") or "")
    prefix = f"{scenario}|{method}|{target}|"
    recent = [item for item in state.current_plan.recent_action_fingerprints if item.startswith(prefix)]
    return len(recent) >= 2


def _prepare_payload_for_scenario(scenario: str, target: str, existing: dict[str, object]) -> dict[str, object]:
    payload: dict[str, object] = {"target": target, **existing}
    if scenario == "attack:probe-auth-surface":
        auth_target = _select_preferred_endpoint_target(existing=existing, fallback_target=target, auth_only=True)
        payload["target"] = auth_target
        inferred_method = str(existing.get("method") or "").upper()
        payload.setdefault("method", inferred_method if inferred_method and inferred_method != "UNKNOWN" else "POST")
        payload.setdefault("json", {"username": "admin", "password": "admin"})
    elif scenario in {
        "recon:homepage",
        "attack:inspect-discovered-path",
        "attack:inspect-structured-resource",
        "attack:enumerate-api-surface",
        "attack:inspect-admin-surface",
        "attack:xss-injection",
        "attack:xxe-injection",
        "attack:prototype-pollution",
        "attack:frontend-signature",
    }:
        payload["target"] = _select_preferred_endpoint_target(existing=existing, fallback_target=target, auth_only=False)
        payload.setdefault("method", "GET")
    elif scenario == "attack:run-shell-recon":
        payload.setdefault("command", "staged-shell-recon")
        payload.setdefault("timeout_seconds", 120)
    elif scenario == "attack:execute-python-poc":
        payload.setdefault(
            "code",
            "import requests\nresp = requests.get(%r, timeout=10)\nprint(resp.status_code)\nprint(resp.text[:500])" % target,
        )
        payload.setdefault("timeout_seconds", 120)
    return payload


def _select_preferred_endpoint_target(existing: dict[str, object], fallback_target: str, auth_only: bool) -> str:
    endpoint = str(existing.get("discovered_endpoint") or existing.get("target") or fallback_target)
    candidates = existing.get("known_endpoints")
    if not isinstance(candidates, list):
        return endpoint or fallback_target
    best = endpoint or fallback_target
    for item in candidates:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "").strip()
        if not path.startswith("/"):
            continue
        method = str(item.get("method") or "").upper()
        signals = {str(signal).lower() for signal in list(item.get("signals") or [])}
        requires_auth = bool(item.get("requires_auth"))
        if auth_only:
            if not ({"auth"} & signals or requires_auth or "token" in path.lower() or "login" in path.lower()):
                continue
            preferred = _join_target(fallback_target, path)
            if method in {"POST", "PUT", "PATCH"}:
                return preferred
            best = preferred
        else:
            return _join_target(fallback_target, path)
    return best or fallback_target


def _join_target(base_target: str, path: str) -> str:
    normalized_base = base_target.rstrip("/")
    return f"{normalized_base}{path}"


def _augment_payload_with_findings(existing: dict[str, object], findings: list[dict[str, object]]) -> dict[str, object]:
    payload = dict(existing)
    endpoints = [item for item in findings if isinstance(item, dict) and item.get("kind") == "endpoint"]
    if endpoints:
        payload.setdefault("known_endpoints", endpoints[:12])
        payload.setdefault("discovered_endpoint", _preferred_endpoint_from_findings(endpoints))
        preferred_method = _preferred_method_from_findings(endpoints)
        if preferred_method:
            payload.setdefault("method", preferred_method)
    return payload


def _preferred_endpoint_from_findings(findings: list[dict[str, object]]) -> str:
    for item in findings:
        path = str(item.get("path") or "").strip()
        method = str(item.get("method") or "").upper()
        signals = {str(signal).lower() for signal in list(item.get("signals") or [])}
        if not path.startswith("/"):
            continue
        if method in {"POST", "PUT", "PATCH"} and ("auth" in signals or "token" in path.lower() or "login" in path.lower()):
            return path
    for item in findings:
        path = str(item.get("path") or "").strip()
        if path.startswith("/"):
            return path
    return ""


def _preferred_method_from_findings(findings: list[dict[str, object]]) -> str:
    for item in findings:
        method = str(item.get("method") or "").upper()
        path = str(item.get("path") or "").strip().lower()
        if method in {"POST", "PUT", "PATCH"} and any(token in path for token in ("token", "login", "auth")):
            return method
    for item in findings:
        method = str(item.get("method") or "").upper()
        if method and method != "UNKNOWN":
            return method
    return ""
