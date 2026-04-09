from __future__ import annotations

import re
import shutil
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

        first_page = self._collect_page(target)
        pages = [first_page]
        for link in self._select_follow_up_links(target, first_page)[: self.max_pages - 1]:
            pages.append(self._collect_page(link))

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
        self.executor([self.cli_command, "open", url, "--json"], self.command_timeout_seconds)
        title_data = self.executor(
            [self.cli_command, "get", "title", "--json"],
            self.command_timeout_seconds,
        )
        url_data = self.executor(
            [self.cli_command, "get", "url", "--json"],
            self.command_timeout_seconds,
        )
        snapshot_data = self.executor(
            [self.cli_command, "snapshot", "-i", "-c", "-d", "5", "--json"],
            self.command_timeout_seconds,
        )
        eval_data = self.executor(
            [self.cli_command, "eval", JS_PAGE_PROBE, "--json"],
            self.command_timeout_seconds,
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

    def _select_follow_up_links(self, target: str, page: PageSnapshot) -> list[str]:
        origin = self._origin(target)
        selected: list[str] = []
        for item in page.links:
            href = urljoin(page.url, str(item.get("href", "")))
            if not href or self._origin(href) != origin:
                continue
            if "?" in href or any(keyword in href.lower() for keyword in SUSPICIOUS_PATH_KEYWORDS):
                if href not in selected:
                    selected.append(href)
        return selected

    def _detect_attack_surfaces(self, pages: list[PageSnapshot]) -> list[str]:
        found: list[str] = []
        has_parameter = any(
            "?" in str(link.get("href", ""))
            for page in pages
            for link in page.links
        ) or any(
            str(form.get("method", "")).lower() == "get"
            or "id" in [str(name).lower() for name in form.get("inputs", [])]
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

    def _origin(self, value: str) -> str:
        parsed = urlparse(value)
        return f"{parsed.scheme}://{parsed.netloc}".lower()

    def _run_command(self, command: list[str], timeout_seconds: int) -> dict:
        raise NotImplementedError("real subprocess execution is added after tests are green")
