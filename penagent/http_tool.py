from __future__ import annotations

import json
import re
from dataclasses import dataclass
from http.cookies import SimpleCookie
from typing import Any, Callable
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request
from urllib.parse import urlparse

from penagent.models import ActionRequest, ToolResponse

FLAG_PATTERN = re.compile(r"flag\{[^{}\r\n]{1,200}\}", re.IGNORECASE)
PATH_PATTERN = re.compile(r'"(/[A-Za-z0-9_./{}:-]+)"')
FORM_PATTERN = re.compile(r"<form[^>]*?(?:action=['\"](?P<action>/[^'\"?#>\s]+))?[^>]*>(?P<body>.*?)</form>", re.IGNORECASE | re.DOTALL)
INPUT_NAME_PATTERN = re.compile(r"<input[^>]*name=['\"](?P<name>[A-Za-z0-9_.:-]{1,80})['\"]", re.IGNORECASE)
SCRIPT_SRC_PATTERN = re.compile(r"<script[^>]*src=['\"](?P<src>/[^'\"?#>\s]+)['\"]", re.IGNORECASE)
DOC_LINK_PATTERN = re.compile(r"/(?:docs|redoc|swagger(?:\.json)?|openapi(?:\.json)?|graphql|api(?:/docs)?)", re.IGNORECASE)


@dataclass(slots=True)
class HttpSessionState:
    cookies: dict[str, str]
    headers: dict[str, str]


class SessionAwareHttpTool:
    def __init__(
        self,
        fetcher: Callable[[dict[str, Any], HttpSessionState, int], dict[str, Any]] | None = None,
        timeout_seconds: int = 15,
    ) -> None:
        self.name = "http_request"
        self.fetcher = fetcher or self._fetch
        self.timeout_seconds = timeout_seconds
        self._session = HttpSessionState(cookies={}, headers={})

    def execute(self, request: ActionRequest) -> ToolResponse:
        target = str(request.payload.get("target") or "").strip()
        if not target:
            return ToolResponse(False, evidence="missing target url", reason="request-failed")

        if request.scenario == "attack:enumerate-api-surface":
            return self._execute_api_enumeration(request, target)
        if request.scenario == "attack:probe-auth-surface":
            return self._execute_auth_probe(request, target)

        method = str(request.payload.get("method") or _infer_method(request.scenario)).upper()
        timeout = _coerce_int(request.payload.get("timeout_seconds"), self.timeout_seconds)
        headers = _coerce_headers(request.payload.get("headers"))
        data = request.payload.get("data")
        json_body = request.payload.get("json")
        follow_redirects = _coerce_bool(request.payload.get("follow_redirects"), True)

        request_spec = {
            "target": target,
            "method": method,
            "headers": headers,
            "data": data,
            "json": json_body,
            "follow_redirects": follow_redirects,
        }
        result = self.fetcher(request_spec, self._session, timeout)
        if not result.get("success"):
            return ToolResponse(
                False,
                evidence=str(result.get("evidence") or "http request failed"),
                reason=str(result.get("reason") or "request-failed"),
            )

        body = str(result.get("body") or "")
        status = str(result.get("status") or "")
        content_type = str(result.get("content_type") or "")
        final_url = str(result.get("final_url") or target)
        evidence = (
            f"status={status} method={method} url={final_url} "
            f"content_type={content_type} body={_summarize(body)}"
        )
        flag_match = FLAG_PATTERN.search(body)
        attack_surfaces = _extract_api_surfaces(body, content_type)
        findings = _extract_findings(final_url, body, content_type, status)
        if headers.get("Authorization") or self._session.headers.get("Authorization"):
            attack_surfaces = list(dict.fromkeys([*attack_surfaces, "authenticated-http"]))
        return ToolResponse(
            success=True,
            evidence=evidence,
            flag=flag_match.group(0) if flag_match else None,
            reason="",
            attack_surfaces=attack_surfaces,
            findings=findings,
        )

    def _execute_api_enumeration(self, request: ActionRequest, target: str) -> ToolResponse:
        timeout = _coerce_int(request.payload.get("timeout_seconds"), self.timeout_seconds)
        endpoints = _build_api_probe_targets(target, request.payload.get("known_endpoints"))
        results = [self._single_request(spec, timeout) for spec in endpoints]
        return _merge_http_results(results, fallback_reason="api-enumeration-failed")

    def _execute_auth_probe(self, request: ActionRequest, target: str) -> ToolResponse:
        timeout = _coerce_int(request.payload.get("timeout_seconds"), self.timeout_seconds)
        targets = _build_auth_probe_targets(target, request.payload)
        results = [self._single_request(spec, timeout) for spec in targets]
        return _merge_http_results(results, fallback_reason="auth-probe-failed")

    def _single_request(self, request_spec: dict[str, Any], timeout: int) -> ToolResponse:
        result = self.fetcher(request_spec, self._session, timeout)
        if not result.get("success"):
            return ToolResponse(
                False,
                evidence=str(result.get("evidence") or "http request failed"),
                reason=str(result.get("reason") or "request-failed"),
            )

        body = str(result.get("body") or "")
        status = str(result.get("status") or "")
        content_type = str(result.get("content_type") or "")
        final_url = str(result.get("final_url") or request_spec.get("target") or "")
        method = str(request_spec.get("method") or "GET").upper()
        evidence = (
            f"status={status} method={method} url={final_url} "
            f"content_type={content_type} body={_summarize(body)}"
        )
        flag_match = FLAG_PATTERN.search(body)
        attack_surfaces = _extract_api_surfaces(body, content_type)
        if request_spec.get("headers") and _coerce_headers(request_spec.get("headers")).get("Authorization"):
            attack_surfaces = list(dict.fromkeys([*attack_surfaces, "authenticated-http"]))
        findings = _extract_findings(final_url, body, content_type, status)
        return ToolResponse(
            success=True,
            evidence=evidence,
            flag=flag_match.group(0) if flag_match else None,
            reason="",
            attack_surfaces=attack_surfaces,
            findings=findings,
        )

    def _fetch(self, request_spec: dict[str, Any], session: HttpSessionState, timeout_seconds: int) -> dict[str, Any]:
        target = str(request_spec.get("target") or "")
        method = str(request_spec.get("method") or "GET").upper()
        headers = dict(session.headers)
        headers.update(_coerce_headers(request_spec.get("headers")))
        headers.setdefault("User-Agent", "penagent/1.0")
        headers.setdefault("Accept", "*/*")

        cookie_header = _format_cookie_header(session.cookies)
        if cookie_header and "Cookie" not in headers:
            headers["Cookie"] = cookie_header

        body_bytes: bytes | None = None
        if request_spec.get("json") is not None:
            headers.setdefault("Content-Type", "application/json")
            body_bytes = json.dumps(request_spec["json"]).encode("utf-8")
        elif request_spec.get("data") is not None:
            raw_data = request_spec["data"]
            if isinstance(raw_data, dict):
                headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
                body_bytes = urllib_parse.urlencode(raw_data).encode("utf-8")
            else:
                body_bytes = str(raw_data).encode("utf-8")

        req = urllib_request.Request(target, data=body_bytes, headers=headers, method=method)
        opener = urllib_request.build_opener(
            urllib_request.HTTPRedirectHandler() if _coerce_bool(request_spec.get("follow_redirects"), True) else _NoRedirectHandler()
        )
        try:
            with opener.open(req, timeout=timeout_seconds) as response:
                body = response.read().decode("utf-8", errors="replace")
                self._update_session_from_headers(session, response.headers)
                if auth_header := headers.get("Authorization"):
                    session.headers["Authorization"] = auth_header
                return {
                    "success": True,
                    "status": response.getcode(),
                    "content_type": response.headers.get("Content-Type", ""),
                    "body": body,
                    "final_url": response.geturl(),
                }
        except urllib_error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            self._update_session_from_headers(session, exc.headers)
            return {
                "success": False,
                "reason": "http-error",
                "evidence": f"status={exc.code} method={method} url={target} body={_summarize(body)}",
            }
        except Exception as exc:
            return {"success": False, "reason": "request-failed", "evidence": f"{type(exc).__name__}: {exc}"}

    def _update_session_from_headers(self, session: HttpSessionState, headers) -> None:
        if headers is None:
            return
        raw_set_cookie = headers.get_all("Set-Cookie") if hasattr(headers, "get_all") else []
        for value in raw_set_cookie or []:
            parsed = SimpleCookie()
            parsed.load(value)
            for key, morsel in parsed.items():
                session.cookies[key] = morsel.value


class _NoRedirectHandler(urllib_request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _extract_api_surfaces(body: str, content_type: str) -> list[str]:
    lowered_ct = content_type.lower()
    lowered_body = body.lower()
    surfaces: list[str] = []
    if "openapi" in lowered_body or "swagger" in lowered_body or "json" in lowered_ct:
        surfaces.append("api-schema")
    if any(token in lowered_body for token in ('"paths"', '"components"', '"/api', 'openapi', 'swagger', 'graphql')):
        surfaces.append("api-endpoints")
    if any(token in lowered_body for token in ("token", "bearer", "authorization", "login")):
        surfaces.append("auth-surface")
    if any(token in lowered_body for token in ("<form", "username", "password", "signin", "login")):
        if "auth-surface" not in surfaces:
            surfaces.append("auth-surface")
    return surfaces


def _build_api_probe_targets(target: str, known_endpoints: object) -> list[dict[str, Any]]:
    base = _service_base_url(target)
    probe_specs: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    defaults = [
        {"target": f"{base}/openapi.json", "method": "GET"},
        {"target": f"{base}/swagger.json", "method": "GET"},
        {"target": f"{base}/docs", "method": "GET"},
        {"target": f"{base}/redoc", "method": "GET"},
        {"target": f"{base}/graphql", "method": "POST", "json": {"query": "{__typename}"}},
        {"target": f"{base}/.well-known/openid-configuration", "method": "GET"},
    ]
    for spec in defaults:
        key = (spec["target"], spec["method"])
        if key not in seen:
            probe_specs.append(spec)
            seen.add(key)
    if isinstance(known_endpoints, list):
        for item in known_endpoints:
            if not isinstance(item, dict):
                continue
            path = str(item.get("path") or "").strip()
            method = str(item.get("method") or "GET").upper()
            if not path.startswith("/"):
                continue
            if method == "UNKNOWN":
                continue
            spec = {"target": _join_service_path(base, path), "method": method}
            if method in {"POST", "PUT", "PATCH"}:
                spec["json"] = {"query": "{__typename}", "username": "admin", "password": "admin"}
            key = (spec["target"], spec["method"])
            if key not in seen:
                probe_specs.append(spec)
                seen.add(key)
    return probe_specs[:10]


def _build_auth_probe_targets(target: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
    target = _service_base_url(target)
    username = str((payload.get("json") or {}).get("username") or "admin")
    password = str((payload.get("json") or {}).get("password") or "admin")
    headers = _coerce_headers(payload.get("headers"))
    candidate_specs: list[dict[str, Any]] = []
    methods = [str(payload.get("method") or "POST").upper(), "POST"]
    auth_paths = _collect_auth_paths(payload)
    for path in auth_paths:
        full_target = path if path.startswith("http") else _join_service_path(target, path)
        for method in methods:
            candidate_specs.append(
                {
                    "target": full_target,
                    "method": method,
                    "headers": headers,
                    "json": {"username": username, "password": password},
                }
            )
            candidate_specs.append(
                {
                    "target": full_target,
                    "method": method,
                    "headers": headers,
                    "data": {"username": username, "password": password},
                }
            )
    if not candidate_specs:
        return []
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in candidate_specs:
        body_kind = "json" if item.get("json") is not None else "form"
        key = (str(item.get("target")), str(item.get("method")), body_kind)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped[:8]


def _collect_auth_paths(payload: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    discovered = str(payload.get("discovered_endpoint") or "").strip()
    if discovered:
        paths.append(discovered)
    known_endpoints = payload.get("known_endpoints")
    if isinstance(known_endpoints, list):
        for item in known_endpoints:
            if not isinstance(item, dict):
                continue
            path = str(item.get("path") or "").strip()
            signals = {str(signal).lower() for signal in list(item.get("signals") or [])}
            if path.startswith("/") and ({"auth"} & signals or "token" in path.lower() or "login" in path.lower() or "auth" in path.lower()):
                paths.append(path)
    if not paths:
        paths.extend(["/token", "/login", "/auth/login", "/api/login"])
    ordered: list[str] = []
    for item in paths:
        if item and item not in ordered:
            ordered.append(item)
    return ordered


def _service_base_url(target: str) -> str:
    parsed = urlparse(target)
    if not parsed.scheme or not parsed.netloc:
        return target.rstrip("/")
    return f"{parsed.scheme}://{parsed.netloc}"


def _join_service_path(base_url: str, path: str) -> str:
    base = _service_base_url(base_url)
    normalized_path = path if path.startswith("/") else f"/{path}"
    return f"{base}{normalized_path}"


def _merge_http_results(results: list[ToolResponse], fallback_reason: str) -> ToolResponse:
    if not results:
        return ToolResponse(False, evidence="no http probes executed", reason=fallback_reason)
    successes = [item for item in results if item.success]
    if fallback_reason == "auth-probe-failed":
        successes = [item for item in successes if _looks_like_auth_success(item)]
    if not successes:
        best_failure = results[0]
        evidence = " | ".join(item.evidence for item in results[:4])
        return ToolResponse(False, evidence=evidence, reason=best_failure.reason or fallback_reason)
    evidence = " | ".join(item.evidence for item in successes[:4])
    findings: list[dict[str, object]] = []
    attack_surfaces: list[str] = []
    flag = None
    for item in successes:
        if item.flag and flag is None:
            flag = item.flag
        for surface in item.attack_surfaces:
            if surface not in attack_surfaces:
                attack_surfaces.append(surface)
        for finding in item.findings:
            if finding not in findings:
                findings.append(finding)
    return ToolResponse(True, evidence=evidence, flag=flag, attack_surfaces=attack_surfaces, findings=findings)


def _extract_findings(target: str, body: str, content_type: str, status: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = [
        {
            "kind": "resource",
            "target": target,
            "content_type": content_type,
            "status": status,
            "signals": _resource_signals(target=target, body=body, content_type=content_type),
            "summary": _summarize(body),
        }
    ]
    for endpoint in _extract_endpoint_specs(target, body, content_type):
        findings.append(endpoint)
    return findings


def _extract_endpoint_specs(target: str, body: str, content_type: str) -> list[dict[str, object]]:
    lowered = body.lower()
    endpoints: list[dict[str, object]] = []
    seen: set[tuple[str, str]] = set()

    if "openapi" in lowered or "swagger" in lowered or "json" in content_type.lower():
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            for path, path_item in list((payload.get("paths") or {}).items())[:12]:
                if not isinstance(path, str) or not path.startswith("/"):
                    continue
                methods = []
                auth_required = False
                request_body = False
                if isinstance(path_item, dict):
                    for method, config in path_item.items():
                        normalized_method = str(method).upper()
                        if normalized_method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
                            continue
                        methods.append(normalized_method)
                        if isinstance(config, dict):
                            if config.get("security"):
                                auth_required = True
                            if config.get("requestBody"):
                                request_body = True
                if not methods:
                    methods = ["GET"]
                primary_method = methods[0]
                key = (path, primary_method)
                if key in seen:
                    continue
                seen.add(key)
                endpoints.append(
                    {
                        "kind": "endpoint",
                        "path": path,
                        "method": primary_method,
                        "methods": methods,
                        "requires_auth": auth_required,
                        "requires_body": request_body,
                        "signals": _endpoint_signals(path, primary_method, auth_required, request_body),
                        "summary": f"discovered endpoint {primary_method} {path}",
                    }
                )
    for path in PATH_PATTERN.findall(body):
        key = (path, "UNKNOWN")
        if path.startswith("/") and key not in seen:
            seen.add(key)
            endpoints.append(
                {
                    "kind": "endpoint",
                    "path": path,
                    "method": "UNKNOWN",
                    "methods": [],
                    "requires_auth": False,
                    "requires_body": False,
                    "signals": _endpoint_signals(path, "UNKNOWN", False, False),
                    "summary": f"discovered endpoint {path}",
                }
            )
        if len(endpoints) >= 12:
            break
    for endpoint in _extract_html_form_endpoints(body):
        key = (str(endpoint.get("path") or ""), str(endpoint.get("method") or "UNKNOWN"))
        if key in seen:
            continue
        seen.add(key)
        endpoints.append(endpoint)
        if len(endpoints) >= 12:
            break
    for endpoint in _extract_script_endpoints(body):
        key = (str(endpoint.get("path") or ""), str(endpoint.get("method") or "UNKNOWN"))
        if key in seen:
            continue
        seen.add(key)
        endpoints.append(endpoint)
        if len(endpoints) >= 12:
            break
    return endpoints[:12]


def _resource_signals(target: str, body: str, content_type: str) -> list[str]:
    lowered = f"{target} {content_type} {body[:3000]}".lower()
    signals: list[str] = []
    for keyword, signal in (
        ("openapi", "api-spec"),
        ("swagger", "api-spec"),
        ("graphql", "graphql"),
        ("token", "auth"),
        ("login", "auth"),
        ("bearer", "auth"),
        ("authorization", "auth"),
        ("admin", "admin"),
        ("debug", "debug"),
        ("upload", "upload"),
    ):
        if keyword in lowered and signal not in signals:
            signals.append(signal)
    return signals


def _extract_html_form_endpoints(body: str) -> list[dict[str, object]]:
    endpoints: list[dict[str, object]] = []
    for match in FORM_PATTERN.finditer(body):
        action = str(match.group("action") or "").strip()
        form_body = str(match.group("body") or "")
        input_names = [item.group("name") for item in INPUT_NAME_PATTERN.finditer(form_body)]
        if not action.startswith("/"):
            continue
        signals = ["html-form"]
        lowered_names = {name.lower() for name in input_names}
        if {"username", "password"} & lowered_names or "password" in lowered_names:
            signals.append("auth")
        endpoints.append(
            {
                "kind": "endpoint",
                "path": action,
                "method": "POST",
                "methods": ["POST"],
                "requires_auth": False,
                "requires_body": True,
                "signals": signals,
                "summary": f"discovered form endpoint POST {action} fields={','.join(input_names[:6])}",
            }
        )
    return endpoints


def _extract_script_endpoints(body: str) -> list[dict[str, object]]:
    endpoints: list[dict[str, object]] = []
    candidates: list[str] = []
    candidates.extend(match.group("src") for match in SCRIPT_SRC_PATTERN.finditer(body))
    candidates.extend(path for path in PATH_PATTERN.findall(body) if DOC_LINK_PATTERN.search(path))
    for candidate in candidates[:12]:
        if not candidate.startswith("/"):
            continue
        signals = ["script-discovered"]
        lowered = candidate.lower()
        if DOC_LINK_PATTERN.search(lowered):
            signals.append("api-spec")
        if any(token in lowered for token in ("token", "login", "auth")):
            signals.append("auth")
        endpoints.append(
            {
                "kind": "endpoint",
                "path": candidate,
                "method": "UNKNOWN",
                "methods": [],
                "requires_auth": False,
                "requires_body": False,
                "signals": signals,
                "summary": f"discovered script/document endpoint {candidate}",
            }
        )
    return endpoints


def _endpoint_signals(path: str, method: str, auth_required: bool, request_body: bool) -> list[str]:
    lowered = f"{method} {path}".lower()
    signals: list[str] = []
    for keyword, signal in (
        ("token", "auth"),
        ("login", "auth"),
        ("auth", "auth"),
        ("admin", "admin"),
        ("debug", "debug"),
        ("config", "config"),
        ("upload", "upload"),
        ("job", "jobs"),
    ):
        if keyword in lowered and signal not in signals:
            signals.append(signal)
    if auth_required and "auth" not in signals:
        signals.append("auth")
    if request_body and "request-body" not in signals:
        signals.append("request-body")
    if method in {"POST", "PUT", "PATCH", "DELETE"} and "state-changing" not in signals:
        signals.append("state-changing")
    return signals


def _looks_like_auth_success(response: ToolResponse) -> bool:
    lowered_evidence = (response.evidence or "").lower()
    if any(token in lowered_evidence for token in ("access_token", "token_type", "set-cookie", "bearer ")):
        return True
    if "authenticated-http" in response.attack_surfaces:
        return True
    return False


def _infer_method(scenario: str) -> str:
    if scenario in {"attack:probe-auth-surface", "attack:submit-discovered-form"}:
        return "POST"
    return "GET"


def _coerce_headers(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(key): str(item) for key, item in value.items() if key is not None and item is not None}


def _coerce_bool(value: object, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes", "on"}:
            return True
        if lowered in {"false", "0", "no", "off"}:
            return False
    return default


def _coerce_int(value: object, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _format_cookie_header(cookies: dict[str, str]) -> str:
    if not cookies:
        return ""
    return "; ".join(f"{key}={value}" for key, value in cookies.items())


def _summarize(text: str, limit: int = 220) -> str:
    normalized = " ".join(text.split())
    if len(normalized) <= limit:
        return normalized
    return normalized[: limit - 3] + "..."
