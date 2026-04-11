# Agent Browser MVP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 用 `agent-browser` 替换 `api` / `mcp` backend 的占位 `browser`，实现真实最小网页交互、同源探索与候选 flag 提取。

**Architecture:** 保持现有 orchestrator 和 tool registry 结构不变，只新增 `AgentBrowserTool` 作为真实浏览器适配层。`demo` backend 继续使用脚本回放；`api` / `mcp` backend 改为注册真实 browser，并保留其他工具占位实现。

**Tech Stack:** Python 3.11、`unittest`、`subprocess`、`agent-browser` CLI

---

> 如果 git 因 safe.directory 阻塞，所有 git 命令前加：`git -c safe.directory=E:/code/Tsec-Hackathon/penagent`

### Task 1: 建立 Browser Tool 缺失时的失败契约

**Files:**
- Create: `tests/test_browser_tool.py`
- Create: `penagent/browser_tool.py`

- [ ] **Step 1: Write the failing test**

```python
import unittest

from penagent.browser_tool import AgentBrowserTool
from penagent.models import ActionRequest


class AgentBrowserToolTests(unittest.TestCase):
    def test_returns_tool_missing_when_cli_is_unavailable(self):
        tool = AgentBrowserTool(cli_command="missing-agent-browser")

        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="收集首页特征并建立首轮攻击面",
                payload={"target": "http://target.local"},
            )
        )

        self.assertFalse(response.success)
        self.assertEqual("tool-missing", response.reason)
        self.assertIn("agent-browser", response.evidence)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m unittest discover -s tests -p test_browser_tool.py -k test_returns_tool_missing_when_cli_is_unavailable -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'penagent.browser_tool'`

- [ ] **Step 3: Write minimal implementation**

```python
from __future__ import annotations

import shutil

from penagent.models import ActionRequest, ToolResponse


class AgentBrowserTool:
    def __init__(self, cli_command: str = "agent-browser") -> None:
        self.name = "browser"
        self.cli_command = cli_command

    def execute(self, request: ActionRequest) -> ToolResponse:
        if shutil.which(self.cli_command) is None:
            return ToolResponse(
                success=False,
                evidence=f"agent-browser CLI not found: {self.cli_command}",
                reason="tool-missing",
            )
        return ToolResponse(
            success=False,
            evidence=f"agent-browser CLI available but scenario not implemented: {request.scenario}",
            reason="command-failed",
        )
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m unittest discover -s tests -p test_browser_tool.py -k test_returns_tool_missing_when_cli_is_unavailable -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add tests/test_browser_tool.py penagent/browser_tool.py
git commit -m "test: 补充 browser 工具缺失测试"
```

### Task 2: 实现基于文档命令的页面采集、同源探索与 flag 提取

**Files:**
- Modify: `tests/test_browser_tool.py`
- Modify: `penagent/browser_tool.py`

- [ ] **Step 1: Write the failing tests**

将 `tests/test_browser_tool.py` 扩展为下面内容：

```python
import unittest

from penagent.browser_tool import AgentBrowserTool
from penagent.models import ActionRequest


class FakeExecutor:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, command, timeout_seconds):
        self.calls.append((command, timeout_seconds))
        if not self.responses:
            raise AssertionError("unexpected browser command")
        return self.responses.pop(0)


class AgentBrowserToolTests(unittest.TestCase):
    def test_returns_tool_missing_when_cli_is_unavailable(self):
        tool = AgentBrowserTool(cli_command="missing-agent-browser")
        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="收集首页特征并建立首轮攻击面",
                payload={"target": "http://target.local"},
            )
        )
        self.assertFalse(response.success)
        self.assertEqual("tool-missing", response.reason)

    def test_extracts_flag_and_same_origin_attack_surfaces(self):
        executor = FakeExecutor(
            responses=[
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Portal"}},
                {"success": True, "data": {"url": "http://target.local/"}},
                {"success": True, "data": {"snapshot": "- link \"View\" [ref=e1]\\n- textbox \"id\" [ref=e2]"}},
                {
                    "success": True,
                    "data": {
                        "result": {
                            "body_text": "Welcome flag{demo-123}",
                            "links": [
                                {"href": "http://target.local/view?id=1", "text": "view"},
                                {"href": "http://evil.local/phish", "text": "offsite"},
                            ],
                            "forms": [
                                {"method": "get", "action": "/search", "inputs": ["id"]}
                            ],
                            "scripts": ["/static/app.js?sign=abc"],
                        }
                    },
                },
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Record"}},
                {"success": True, "data": {"url": "http://target.local/view?id=1"}},
                {"success": True, "data": {"snapshot": "- text \"record\" [ref=e3]"}},
                {
                    "success": True,
                    "data": {
                        "result": {
                            "body_text": "still here",
                            "links": [],
                            "forms": [],
                            "scripts": [],
                        }
                    },
                },
            ]
        )
        tool = AgentBrowserTool(cli_command="agent-browser", executor=executor, cli_exists=True)

        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="收集首页特征并建立首轮攻击面",
                payload={"target": "http://target.local"},
            )
        )

        self.assertTrue(response.success)
        self.assertEqual("flag{demo-123}", response.flag)
        self.assertIn("parameter-injection", response.attack_surfaces)
        self.assertIn("frontend-signature", response.attack_surfaces)
        self.assertIn("view?id=1", response.evidence)
        self.assertNotIn("evil.local", response.evidence)
        self.assertTrue(any(command[1] == "snapshot" for command, _ in executor.calls))

    def test_marks_homepage_no_entry_when_nothing_useful_is_found(self):
        executor = FakeExecutor(
            responses=[
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Landing"}},
                {"success": True, "data": {"url": "http://target.local/"}},
                {"success": True, "data": {"snapshot": "- text \"hello\" [ref=e1]"}},
                {
                    "success": True,
                    "data": {
                        "result": {
                            "body_text": "hello world",
                            "links": [],
                            "forms": [],
                            "scripts": [],
                        }
                    },
                },
            ]
        )
        tool = AgentBrowserTool(cli_command="agent-browser", executor=executor, cli_exists=True)

        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="收集首页特征并建立首轮攻击面",
                payload={"target": "http://target.local"},
            )
        )

        self.assertTrue(response.success)
        self.assertIsNone(response.flag)
        self.assertEqual(["homepage-no-entry"], response.attack_surfaces)
        self.assertEqual("", response.reason)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest discover -s tests -p test_browser_tool.py -v`
Expected: FAIL because `AgentBrowserTool.__init__()` does not accept `executor` / `cli_exists`, and browser parsing logic is missing

- [ ] **Step 3: Write minimal implementation**

将 `penagent/browser_tool.py` 扩展为下面结构：

```python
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
            return ToolResponse(success=False, evidence="missing target url", reason="navigation-failed")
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
            page.title + "\n" + page.body_text + "\n" + page.snapshot
            for page in pages
        )
        flag_match = FLAG_PATTERN.search(combined_text)
        return ToolResponse(
            success=True,
            evidence=self._build_evidence(first_page, pages),
            flag=flag_match.group(0) if flag_match else None,
            fingerprint_tags=self._detect_fingerprint_tags(pages),
            attack_surfaces=self._detect_attack_surfaces(pages),
        )

    def _cli_exists(self) -> bool:
        if self.cli_exists is not None:
            return self.cli_exists
        return shutil.which(self.cli_command) is not None

    def _collect_page(self, url: str) -> PageSnapshot:
        self.executor([self.cli_command, "open", url, "--json"], self.command_timeout_seconds)
        title_data = self.executor([self.cli_command, "get", "title", "--json"], self.command_timeout_seconds)
        url_data = self.executor([self.cli_command, "get", "url", "--json"], self.command_timeout_seconds)
        snapshot_data = self.executor(
            [self.cli_command, "snapshot", "-i", "-c", "-d", "5", "--json"],
            self.command_timeout_seconds,
        )
        eval_data = self.executor([self.cli_command, "eval", JS_PAGE_PROBE, "--json"], self.command_timeout_seconds)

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
            "?" in link.get("href", "")
            for page in pages
            for link in page.links
        ) or any(
            str(form.get("method", "")).lower() == "get" or "id" in [str(name).lower() for name in form.get("inputs", [])]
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
        text = "\n".join(page.title + "\n" + page.body_text for page in pages).lower()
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
```

这里刻意先让 `_run_command()` 抛 `NotImplementedError`，因为当前测试全部通过注入 `executor`，还不需要真实 subprocess。

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m unittest discover -s tests -p test_browser_tool.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add tests/test_browser_tool.py penagent/browser_tool.py
git commit -m "feat: 实现 browser 最小探索逻辑"
```

### Task 3: 接入真实 CLI 执行并替换运行时 browser 装配

**Files:**
- Create: `tests/test_main_entrypoints.py`
- Modify: `penagent/browser_tool.py`
- Modify: `penagent/__main__.py`

- [ ] **Step 1: Write the failing tests**

新建 `tests/test_main_entrypoints.py`：

```python
import unittest

from penagent.__main__ import _build_demo_registry, _build_runtime_registry
from penagent.browser_tool import AgentBrowserTool
from penagent.tools import ScriptedTool


class MainEntrypointTests(unittest.TestCase):
    def test_demo_registry_keeps_scripted_browser(self):
        registry = _build_demo_registry(mode="success")
        self.assertIsInstance(registry._tools["browser"], ScriptedTool)

    def test_runtime_registry_uses_agent_browser_tool(self):
        registry = _build_runtime_registry()
        self.assertIsInstance(registry._tools["browser"], AgentBrowserTool)
        self.assertIn("dirscan", registry._tools)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest discover -s tests -p test_main_entrypoints.py -v`
Expected: FAIL because `_build_runtime_registry` does not exist

- [ ] **Step 3: Write minimal implementation**

先把 `penagent/browser_tool.py` 的真实执行补上：

```python
import json
import subprocess
```

把 `_run_command()` 替换成：

```python
    def _run_command(self, command: list[str], timeout_seconds: int) -> dict:
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=timeout_seconds,
                check=False,
            )
        except FileNotFoundError:
            return {"success": False, "reason": "tool-missing", "stderr": f"command not found: {command[0]}"}
        except subprocess.TimeoutExpired:
            return {"success": False, "reason": "timeout", "stderr": f"timeout after {timeout_seconds}s"}

        if completed.returncode != 0:
            return {
                "success": False,
                "reason": "command-failed",
                "stderr": completed.stderr.strip(),
                "stdout": completed.stdout.strip(),
            }

        stdout = completed.stdout.strip()
        if not stdout:
            return {"success": True, "data": {}}
        try:
            return json.loads(stdout)
        except json.JSONDecodeError:
            return {"success": True, "data": {"raw": stdout}}
```

再把 `execute()` 包一层异常映射：

```python
    def execute(self, request: ActionRequest) -> ToolResponse:
        target = request.payload.get("target", "").strip()
        if not target:
            return ToolResponse(success=False, evidence="missing target url", reason="navigation-failed")
        if not self._cli_exists():
            return ToolResponse(success=False, evidence=f"agent-browser CLI not found: {self.cli_command}", reason="tool-missing")

        try:
            first_page = self._collect_page(target)
            pages = [first_page]
            for link in self._select_follow_up_links(target, first_page)[: self.max_pages - 1]:
                pages.append(self._collect_page(link))
        except RuntimeError as exc:
            reason = str(exc)
            return ToolResponse(success=False, evidence=f"agent-browser execution failed: {reason}", reason=reason)

        combined_text = "\n".join(page.title + "\n" + page.body_text + "\n" + page.snapshot for page in pages)
        flag_match = FLAG_PATTERN.search(combined_text)
        return ToolResponse(
            success=True,
            evidence=self._build_evidence(first_page, pages),
            flag=flag_match.group(0) if flag_match else None,
            fingerprint_tags=self._detect_fingerprint_tags(pages),
            attack_surfaces=self._detect_attack_surfaces(pages),
        )
```

并把 `_collect_page()` 的命令结果校验补齐：

```python
    def _collect_page(self, url: str) -> PageSnapshot:
        open_data = self.executor([self.cli_command, "open", url, "--json"], self.command_timeout_seconds)
        if not open_data.get("success", False):
            raise RuntimeError(str(open_data.get("reason", "navigation-failed")))

        title_data = self.executor([self.cli_command, "get", "title", "--json"], self.command_timeout_seconds)
        url_data = self.executor([self.cli_command, "get", "url", "--json"], self.command_timeout_seconds)
        snapshot_data = self.executor(
            [self.cli_command, "snapshot", "-i", "-c", "-d", "5", "--json"],
            self.command_timeout_seconds,
        )
        eval_data = self.executor([self.cli_command, "eval", JS_PAGE_PROBE, "--json"], self.command_timeout_seconds)
        for payload in (title_data, url_data, snapshot_data, eval_data):
            if not payload.get("success", False):
                raise RuntimeError(str(payload.get("reason", "command-failed")))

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
```

最后在 `penagent/__main__.py` 增加真实运行时 registry，并替换 `api` / `mcp` backend：

```python
from penagent.browser_tool import AgentBrowserTool
```

```python
def _build_runtime_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(AgentBrowserTool())
    registry.register(
        ScriptedTool(
            name="dirscan",
            responses={
                "attack:homepage-no-entry": [
                    ToolResponse(success=False, evidence="placeholder: toolchain not integrated", reason="todo")
                ]
            },
        )
    )
    return registry
```

把两处 orchestrator 构造从：

```python
tool_registry=_build_placeholder_registry(),
```

改成：

```python
tool_registry=_build_runtime_registry(),
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python -m unittest discover -s tests -p test_main_entrypoints.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add tests/test_main_entrypoints.py penagent/browser_tool.py penagent/__main__.py
git commit -m "feat: 接入真实 browser 运行时装配"
```

### Task 4: 更新说明文档并做完成前验证

**Files:**
- Modify: `README.md`

- [ ] **Step 1: Update README with installation and runtime notes**

在 `README.md` 的 Quick Start / Important Current Limitation 附近补充：

```md
## Agent Browser Setup

`api` 与 `mcp` backend 现在使用 `agent-browser` 作为真实网页交互工具。

Before running them, install the CLI locally:

```bash
npm install -g agent-browser
agent-browser install
```

The implementation uses documented commands including `open`, `snapshot -i -c -d 5 --json`, `get title --json`, `get url --json`, and `eval <js> --json`.

If the CLI is missing, the run will fail with `tool-missing` evidence instead of silently falling back to scripted browser responses.
```

把旧的限制说明从“`api` 和 `mcp` 的 browser 仍是 placeholder”改成“其余工具仍是 placeholder，browser 已接入真实实现”。

- [ ] **Step 2: Run targeted tests**

Run:

```bash
python -m unittest discover -s tests -p test_browser_tool.py -v
python -m unittest discover -s tests -p test_main_entrypoints.py -v
python -m unittest discover -s tests -p test_orchestrator.py -v
python -m unittest discover -s tests -p test_platform_clients.py -v
```
Expected: all PASS

- [ ] **Step 3: Run full verification**

Run: `python -m unittest discover -s tests -v`
Expected: all PASS

- [ ] **Step 4: Verify tool-missing behavior manually**

Run:

```bash
python -c "from penagent.browser_tool import AgentBrowserTool; from penagent.models import ActionRequest; tool = AgentBrowserTool(cli_command='missing-agent-browser'); response = tool.execute(ActionRequest(tool_name='browser', scenario='recon:homepage', objective='probe', payload={'target': 'http://demo.local'})); print(response.reason); print(response.evidence)"
```

Expected:
- first line contains `tool-missing`
- second line contains `agent-browser CLI not found`

- [ ] **Step 5: Commit**

```bash
git add README.md
git commit -m "docs: 更新 agent-browser 接入说明"
```

