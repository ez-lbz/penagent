import unittest

from penagent.http_tool import SessionAwareHttpTool
from penagent.models import ActionRequest


class HttpFetchToolTests(unittest.TestCase):
    def test_extracts_flag_from_json_resource(self):
        tool = SessionAwareHttpTool(
            fetcher=lambda request_spec, session, timeout: {
                "success": True,
                "status": 200,
                "content_type": "application/json",
                "final_url": request_spec["target"],
                "body": '{"openapi":"3.0.0","paths":{"/token":{"post":{"summary":"login"}}},"note":"flag{api-demo}"}',
            }
        )

        response = tool.execute(
            ActionRequest(
                tool_name="http_request",
                scenario="attack:inspect-structured-resource",
                objective="fetch schema",
                payload={"target": "http://target.local/openapi.json"},
            )
        )

        self.assertTrue(response.success)
        self.assertEqual("flag{api-demo}", response.flag)
        self.assertIn("api-schema", response.attack_surfaces)
        self.assertTrue(any(item.get("kind") == "endpoint" and item.get("path") == "/token" and item.get("method") == "POST" for item in response.findings))

    def test_preserves_auth_session_signal(self):
        tool = SessionAwareHttpTool(
            fetcher=lambda request_spec, session, timeout: {
                "success": True,
                "status": 200,
                "content_type": "application/json",
                "final_url": request_spec["target"],
                "body": '{"ok":true}',
            }
        )

        response = tool.execute(
            ActionRequest(
                tool_name="http_request",
                scenario="attack:probe-auth-surface",
                objective="auth probe",
                payload={"target": "http://target.local/token", "method": "POST", "headers": {"Authorization": "Bearer test"}},
            )
        )

        self.assertTrue(response.success)
        self.assertIn("authenticated-http", response.attack_surfaces)

    def test_html_discovered_endpoint_does_not_force_get_method(self):
        tool = SessionAwareHttpTool(
            fetcher=lambda request_spec, session, timeout: {
                "success": True,
                "status": 200,
                "content_type": "text/html; charset=utf-8",
                "final_url": request_spec["target"],
                "body": '<html><body><a href="/token">token</a></body></html>',
            }
        )

        response = tool.execute(
            ActionRequest(
                tool_name="http_request",
                scenario="recon:homepage",
                objective="discover endpoints",
                payload={"target": "http://target.local"},
            )
        )

        endpoint = next(item for item in response.findings if item.get("kind") == "endpoint")
        self.assertEqual("UNKNOWN", endpoint.get("method"))
        self.assertEqual([], endpoint.get("methods"))

    def test_enumerate_api_surface_runs_multiple_probe_targets(self):
        calls = []

        def fetcher(request_spec, session, timeout):
            calls.append(dict(request_spec))
            if request_spec["target"].endswith("/openapi.json"):
                return {
                    "success": True,
                    "status": 200,
                    "content_type": "application/json",
                    "final_url": request_spec["target"],
                    "body": '{"openapi":"3.1.0","paths":{"/token":{"post":{}}}}',
                }
            return {
                "success": True,
                "status": 200,
                "content_type": "text/html",
                "final_url": request_spec["target"],
                "body": "ok",
            }

        tool = SessionAwareHttpTool(fetcher=fetcher)
        response = tool.execute(
            ActionRequest(
                tool_name="http_request",
                scenario="attack:enumerate-api-surface",
                objective="enumerate api",
                payload={"target": "http://target.local", "known_endpoints": [{"path": "/token", "method": "POST"}]},
            )
        )

        self.assertTrue(response.success)
        self.assertTrue(any(call["target"].endswith("/openapi.json") for call in calls))
        self.assertTrue(any(call["target"].endswith("/graphql") for call in calls))
        self.assertTrue(any(item.get("path") == "/token" and item.get("method") == "POST" for item in response.findings))

    def test_probe_auth_surface_tries_json_and_form_payloads(self):
        calls = []

        def fetcher(request_spec, session, timeout):
            calls.append(dict(request_spec))
            if request_spec.get("data") is not None:
                return {
                    "success": True,
                    "status": 200,
                    "content_type": "application/json",
                    "final_url": request_spec["target"],
                    "body": '{"access_token":"abc"}',
                }
            return {
                "success": False,
                "reason": "http-error",
                "evidence": "status=415",
            }

        tool = SessionAwareHttpTool(fetcher=fetcher)
        response = tool.execute(
            ActionRequest(
                tool_name="http_request",
                scenario="attack:probe-auth-surface",
                objective="probe auth",
                payload={
                    "target": "http://target.local/token",
                    "known_endpoints": [{"path": "/token", "method": "POST", "signals": ["auth"]}],
                    "json": {"username": "admin", "password": "admin"},
                },
            )
        )

        self.assertTrue(response.success)
        self.assertTrue(any(call.get("json") is not None for call in calls))
        self.assertTrue(any(call.get("data") is not None for call in calls))
        self.assertIn("auth-surface", response.attack_surfaces)

    def test_probe_auth_surface_rejects_html_login_page_as_success(self):
        tool = SessionAwareHttpTool(
            fetcher=lambda request_spec, session, timeout: {
                "success": True,
                "status": 200,
                "content_type": "text/html; charset=utf-8",
                "final_url": request_spec["target"],
                "body": '<html><form><input name="username" /><input name="password" /></form></html>',
            }
        )

        response = tool.execute(
            ActionRequest(
                tool_name="http_request",
                scenario="attack:probe-auth-surface",
                objective="probe auth",
                payload={"target": "http://target.local/token", "known_endpoints": [{"path": "/token", "method": "POST", "signals": ["auth"]}]},
            )
        )

        self.assertFalse(response.success)

    def test_enumeration_skips_unknown_method_known_endpoints(self):
        calls = []

        def fetcher(request_spec, session, timeout):
            calls.append(dict(request_spec))
            return {
                "success": True,
                "status": 200,
                "content_type": "text/html",
                "final_url": request_spec["target"],
                "body": "ok",
            }

        tool = SessionAwareHttpTool(fetcher=fetcher)
        tool.execute(
            ActionRequest(
                tool_name="http_request",
                scenario="attack:enumerate-api-surface",
                objective="enumerate api",
                payload={"target": "http://target.local", "known_endpoints": [{"path": "/token", "method": "UNKNOWN"}]},
            )
        )

        self.assertFalse(any(call["target"].endswith("/token") and call["method"] == "GET" for call in calls))

    def test_enumeration_uses_service_root_not_endpoint_as_base(self):
        calls = []

        def fetcher(request_spec, session, timeout):
            calls.append(dict(request_spec))
            return {
                "success": True,
                "status": 200,
                "content_type": "text/html",
                "final_url": request_spec["target"],
                "body": "ok",
            }

        tool = SessionAwareHttpTool(fetcher=fetcher)
        tool.execute(
            ActionRequest(
                tool_name="http_request",
                scenario="attack:enumerate-api-surface",
                objective="enumerate api",
                payload={"target": "http://target.local/token", "known_endpoints": [{"path": "/token", "method": "POST"}]},
            )
        )

        targets = [call["target"] for call in calls]
        self.assertIn("http://target.local/openapi.json", targets)
        self.assertNotIn("http://target.local/token/openapi.json", targets)
        self.assertNotIn("http://target.local/token/token", targets)

    def test_html_extracts_form_and_document_endpoints(self):
        tool = SessionAwareHttpTool(
            fetcher=lambda request_spec, session, timeout: {
                "success": True,
                "status": 200,
                "content_type": "text/html; charset=utf-8",
                "final_url": request_spec["target"],
                "body": (
                    '<html><head><script src="/assets/app.js"></script></head>'
                    '<body><a href="/docs">Docs</a>'
                    '<form action="/login"><input name="username" /><input name="password" /></form>'
                    '<script>const api="/openapi.json";</script></body></html>'
                ),
            }
        )

        response = tool.execute(
            ActionRequest(
                tool_name="http_request",
                scenario="recon:homepage",
                objective="discover html structure",
                payload={"target": "http://target.local"},
            )
        )

        self.assertTrue(response.success)
        endpoints = [item for item in response.findings if item.get("kind") == "endpoint"]
        self.assertFalse(any(item.get("path") == "/login" and item.get("method") == "POST" for item in endpoints))
        self.assertTrue(any(item.get("path") == "/docs" for item in endpoints))
        self.assertTrue(any(item.get("path") == "/openapi.json" for item in endpoints))

    def test_html_form_without_action_does_not_invent_login_endpoint(self):
        tool = SessionAwareHttpTool(
            fetcher=lambda request_spec, session, timeout: {
                "success": True,
                "status": 200,
                "content_type": "text/html; charset=utf-8",
                "final_url": request_spec["target"],
                "body": '<html><body><form><input name="username" /><input name="password" /></form></body></html>',
            }
        )

        response = tool.execute(
            ActionRequest(
                tool_name="http_request",
                scenario="recon:homepage",
                objective="discover html structure",
                payload={"target": "http://target.local"},
            )
        )

        endpoints = [item for item in response.findings if item.get("kind") == "endpoint"]
        self.assertFalse(any(item.get("path") == "/login" for item in endpoints))


if __name__ == "__main__":
    unittest.main()
