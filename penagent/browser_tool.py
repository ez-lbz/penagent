from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urljoin, urlparse

from penagent.models import ActionRequest, ToolResponse

FLAG_PATTERN = re.compile(r"flag\{[^{}\r\n]{1,200}\}", re.IGNORECASE)
SUSPICIOUS_PATH_KEYWORDS = ("flag", "admin", "debug", "test", "api", "source")
JS_PAGE_PROBE = """
(() => ({
  body_text: document.body?.innerText ?? '',
  links: Array.from(document.links).map((link) => ({
    href: link.href,
    text: (link.innerText || link.textContent || '').trim(),
  })),
  forms: Array.from(document.forms).map((form) => ({
    method: (form.method || 'get').toLowerCase(),
    action: form.action || '',
    inputs: Array.from(form.elements).map((element) => element.name || element.id || element.type || ''),
  })),
  scripts: Array.from(document.scripts).map((script) => script.src || script.textContent || ''),
}))()
""".strip()


@dataclass(slots=True)
class PageSnapshot:
    title: str
    url: str
    snapshot: str
    body_text: str
    links: list[dict[str, str]]
    forms: list[dict[str, object]]
    scripts: list[str]


@dataclass(slots=True)
class BrowserCommandFailure(Exception):
    reason: str
    evidence: str


class AgentBrowserTool:
    def __init__(
        self,
        cli_command: str = "agent-browser",
        executor: Callable[[list[str], int], dict] | None = None,
        cli_exists: bool | None = None,
        max_pages: int = 5,
        command_timeout_seconds: int = 20,
    ) -> None:
        self.name = "browser"
        self.cli_command = cli_command
        self.executor = executor or self._run_command
        self.cli_exists = cli_exists
        self.max_pages = max_pages
        self.command_timeout_seconds = command_timeout_seconds

    def execute(self, request: ActionRequest) -> ToolResponse:
        target = request.payload.get("target", "").strip()
        if not target:
            return ToolResponse(
                success=False,
                evidence="missing target url",
                reason="navigation-failed",
            )
        if not self._cli_exists():
            return ToolResponse(
                success=False,
                evidence=f"agent-browser CLI not found: {self.cli_command}",
                reason="tool-missing",
            )

        try:
            first_page = self._collect_page(target)
            pages = [first_page]
            for link in self._select_follow_up_links(target, first_page)[: self.max_pages - 1]:
                pages.append(self._collect_page(link))
        except BrowserCommandFailure as failure:
            return ToolResponse(
                success=False,
                evidence=failure.evidence,
                reason=failure.reason,
            )

        combined_text = "\n".join(
            f"{page.title}\n{page.body_text}\n{page.snapshot}" for page in pages
        )
        flag_match = FLAG_PATTERN.search(combined_text)
        return ToolResponse(
            success=True,
            evidence=self._build_evidence(first_page, pages),
            flag=flag_match.group(0) if flag_match else None,
            reason="",
            fingerprint_tags=self._detect_fingerprint_tags(pages),
            attack_surfaces=self._detect_attack_surfaces(pages),
        )

    def _cli_exists(self) -> bool:
        if self.cli_exists is not None:
            return self.cli_exists
        return shutil.which(self.cli_command) is not None

    def _collect_page(self, url: str) -> PageSnapshot:
        self._execute_browser_command(
            [self.cli_command, "open", url, "--json"],
            failure_reason="navigation-failed",
        )
        title_data = self._execute_browser_command(
            [self.cli_command, "get", "title", "--json"],
            failure_reason="command-failed",
        )
        url_data = self._execute_browser_command(
            [self.cli_command, "get", "url", "--json"],
            failure_reason="command-failed",
        )
        snapshot_data = self._execute_browser_command(
            [self.cli_command, "snapshot", "-i", "-c", "-d", "5", "--json"],
            failure_reason="command-failed",
        )
        eval_data = self._execute_browser_command(
            [self.cli_command, "eval", JS_PAGE_PROBE, "--json"],
            failure_reason="command-failed",
        )

        title = str(title_data.get("data", {}).get("title", ""))
        current_url = str(url_data.get("data", {}).get("url", url))
        snapshot = str(snapshot_data.get("data", {}).get("snapshot", ""))
        probe_result = eval_data.get("data", {}).get("result", {})
        return PageSnapshot(
            title=title,
            url=current_url,
            snapshot=snapshot,
            body_text=str(probe_result.get("body_text", "")),
            links=list(probe_result.get("links", [])),
            forms=list(probe_result.get("forms", [])),
            scripts=[str(item) for item in probe_result.get("scripts", [])],
        )

    def _execute_browser_command(
        self,
        command: list[str],
        failure_reason: str,
    ) -> dict:
        result = self.executor(command, self.command_timeout_seconds)
        if result.get("success"):
            return result

        evidence = self._build_failure_evidence(command, result)
        raise BrowserCommandFailure(reason=failure_reason, evidence=evidence)

    def _build_failure_evidence(self, command: list[str], result: dict) -> str:
        details: list[str] = []
        for key in ("reason", "message", "error"):
            value = result.get(key)
            if value:
                details.append(str(value))
        data = result.get("data")
        if data:
            details.append(str(data))

        detail_text = " | ".join(details)
        prefix = f"browser command failed: {' '.join(command[1:3])}"
        if detail_text:
            return f"{prefix} {detail_text}".strip()
        return prefix

    def _select_follow_up_links(self, target: str, page: PageSnapshot) -> list[str]:
        selected: list[str] = []
        for item in page.links:
            href = urljoin(page.url, str(item.get("href", "")))
            if not href or not self._is_same_origin(target, href):
                continue
            if "?" in href or any(keyword in href.lower() for keyword in SUSPICIOUS_PATH_KEYWORDS):
                if href not in selected:
                    selected.append(href)
        return selected

    def _detect_attack_surfaces(self, pages: list[PageSnapshot]) -> list[str]:
        found: list[str] = []
        has_parameter = any(
            self._is_same_origin(page.url, str(link.get("href", "")))
            and "?" in urljoin(page.url, str(link.get("href", "")))
            for page in pages
            for link in page.links
        ) or any(
            self._is_same_origin(page.url, str(form.get("action", "")) or page.url)
            and (
                str(form.get("method", "")).lower() == "get"
                or "id" in [str(name).lower() for name in form.get("inputs", [])]
            )
            for page in pages
            for form in page.forms
        )
        if has_parameter:
            found.append("parameter-injection")

        has_signature = any(
            "sign" in script.lower() or "token" in script.lower()
            for page in pages
            for script in page.scripts
        )
        if has_signature:
            found.append("frontend-signature")

        if not found:
            found.append("homepage-no-entry")
        return found

    def _detect_fingerprint_tags(self, pages: list[PageSnapshot]) -> list[str]:
        text = "\n".join(f"{page.title}\n{page.body_text}" for page in pages).lower()
        tags: list[str] = []
        for keyword in ("react", "vue", "angular", "next", "php", "django", "flask"):
            if keyword in text and keyword not in tags:
                tags.append(keyword)
        return tags

    def _build_evidence(self, first_page: PageSnapshot, pages: list[PageSnapshot]) -> str:
        links = ", ".join(self._select_follow_up_links(first_page.url, first_page))
        return f"visited={len(pages)} title={first_page.title} links={links}".strip()

    def _is_same_origin(self, base_url: str, candidate_url: str) -> bool:
        resolved = urljoin(base_url, candidate_url)
        return bool(resolved) and self._origin(base_url) == self._origin(resolved)

    def _origin(self, value: str) -> str:
        parsed = urlparse(value)
        return f"{parsed.scheme}://{parsed.netloc}".lower()

    def _run_command(self, command: list[str], timeout_seconds: int) -> dict:
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except FileNotFoundError as error:
            return {
                "success": False,
                "reason": "tool-missing",
                "stderr": str(error),
            }
        except subprocess.TimeoutExpired as error:
            stderr = error.stderr if isinstance(error.stderr, str) else ""
            if not stderr:
                stderr = str(error)
            return {
                "success": False,
                "reason": "timeout",
                "stderr": stderr,
            }

        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        if completed.returncode != 0:
            return {
                "success": False,
                "reason": "command-failed",
                "stderr": stderr,
                "stdout": stdout,
            }

        if not stdout.strip():
            return {"success": True, "data": {}}

        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            return {"success": True, "data": {"raw": stdout}}

        if isinstance(parsed, dict) and "success" in parsed:
            return parsed
        return {"success": True, "data": parsed}
