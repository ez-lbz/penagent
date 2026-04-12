import asyncio
import unittest

from penagent.services import (
    ApiClientConfig,
    HttpApiChallengeClient,
    McpChallengeClient,
    McpSdkToolCaller,
    PlatformClientError,
)


class FakeHttpTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, headers, payload, timeout_seconds):
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": headers,
                "payload": payload,
                "timeout_seconds": timeout_seconds,
            }
        )
        if not self.responses:
            raise AssertionError("unexpected http call")
        return self.responses.pop(0)


class FakeMcpCaller:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def call_tool(self, tool_name, arguments):
        self.calls.append((tool_name, arguments))
        if not self.responses:
            raise AssertionError("unexpected mcp tool call")
        return self.responses.pop(0)


class StubMcpSdkToolCaller(McpSdkToolCaller):
    async def _call_tool_async(self, tool_name, arguments):
        return {"tool_name": tool_name, "arguments": arguments}


class PlatformClientTests(unittest.TestCase):
    def test_http_api_client_maps_platform_contract(self):
        transport = FakeHttpTransport(
            responses=[
                {
                    "code": 0,
                    "message": "success",
                    "data": {
                        "current_level": 1,
                        "challenges": [
                            {
                                "title": "Employee Admin",
                                "code": "web-easy-01",
                                "difficulty": "easy",
                                "level": 1,
                                "total_score": 100,
                                "total_got_score": 0,
                                "flag_count": 1,
                                "flag_got_count": 0,
                                "hint_viewed": False,
                                "instance_status": "stopped",
                                "entrypoint": None,
                            }
                        ],
                    },
                },
                {
                    "code": 0,
                    "message": "start",
                    "data": ["192.168.1.100:8080"],
                },
                {
                    "code": 0,
                    "message": "submit",
                    "data": {
                        "correct": True,
                        "message": "ok",
                        "flag_count": 1,
                        "flag_got_count": 1,
                    },
                },
                {
                    "code": 0,
                    "message": "hint",
                    "data": {
                        "code": "web-easy-01",
                        "hint_content": "check robots.txt",
                    },
                },
                {
                    "code": 0,
                    "message": "stop",
                    "data": None,
                },
            ]
        )

        client = HttpApiChallengeClient(
            config=ApiClientConfig(
                base_url="http://platform.local/api",
                agent_token="token-123",
                preferred_code="web-easy-01",
                min_interval_seconds=0.0,
            ),
            transport=transport,
        )

        challenge = client.fetch_challenge()
        self.assertEqual("web-easy-01", challenge.challenge_id)
        self.assertEqual("192.168.1.100:8080", challenge.target)
        self.assertEqual("http://192.168.1.100:8080", challenge.entry_url)
        self.assertTrue(client.has_hint())

        submit_ok = client.submit_flag("web-easy-01", "flag{demo}")
        submit_detail = client.submit_flag_detail()
        hint_text = client.fetch_hint("web-easy-01")
        client.stop_challenge("web-easy-01")

        self.assertTrue(submit_ok)
        self.assertTrue(submit_detail.get("correct"))
        self.assertEqual(1, submit_detail.get("flag_got_count"))
        self.assertEqual("check robots.txt", hint_text)
        self.assertFalse(client.has_hint())

        self.assertEqual("GET", transport.calls[0]["method"])
        self.assertEqual("http://platform.local/api/challenges", transport.calls[0]["url"])
        self.assertEqual("token-123", transport.calls[0]["headers"]["Agent-Token"])
        self.assertEqual({"code": "web-easy-01"}, transport.calls[1]["payload"])
        self.assertEqual({"code": "web-easy-01", "flag": "flag{demo}"}, transport.calls[2]["payload"])
        self.assertEqual({"code": "web-easy-01"}, transport.calls[3]["payload"])
        self.assertEqual({"code": "web-easy-01"}, transport.calls[4]["payload"])

    def test_mcp_client_maps_tool_names_and_payload(self):
        caller = FakeMcpCaller(
            responses=[
                {
                    "current_level": 2,
                    "challenges": [
                        {
                            "title": "Portal",
                            "code": "BwAMWQASB1ROWFA",
                            "difficulty": "easy",
                            "level": 2,
                            "total_score": 100,
                            "total_got_score": 0,
                            "flag_count": 1,
                            "flag_got_count": 0,
                            "hint_viewed": False,
                            "instance_status": "stopped",
                            "entrypoint": None,
                        }
                    ],
                },
                {
                    "message": "started",
                    "entrypoint": ["10.0.0.5:8080"],
                },
                {
                    "correct": True,
                    "message": "ok",
                    "flag_count": 1,
                    "flag_got_count": 1,
                },
                {
                    "code": "BwAMWQASB1ROWFA",
                    "hint_content": "check id parameter",
                },
                {
                    "message": "stopped",
                },
            ]
        )

        client = McpChallengeClient(
            tool_caller=caller,
            preferred_code="BwAMWQASB1ROWFA",
            min_interval_seconds=0.0,
        )

        challenge = client.fetch_challenge()
        self.assertEqual("BwAMWQASB1ROWFA", challenge.challenge_id)
        self.assertEqual("10.0.0.5:8080", challenge.target)
        self.assertEqual("http://10.0.0.5:8080", challenge.entry_url)
        self.assertTrue(client.has_hint())

        submit_ok = client.submit_flag("BwAMWQASB1ROWFA", "flag{ok}")
        submit_detail = client.submit_flag_detail()
        hint_text = client.fetch_hint("BwAMWQASB1ROWFA")
        client.stop_challenge("BwAMWQASB1ROWFA")

        self.assertTrue(submit_ok)
        self.assertTrue(submit_detail.get("correct"))
        self.assertEqual(1, submit_detail.get("flag_got_count"))
        self.assertEqual("check id parameter", hint_text)
        self.assertFalse(client.has_hint())

        self.assertEqual(
            [
                ("list_challenges", {}),
                ("start_challenge", {"code": "BwAMWQASB1ROWFA"}),
                ("submit_flag", {"code": "BwAMWQASB1ROWFA", "flag": "flag{ok}"}),
                ("view_hint", {"code": "BwAMWQASB1ROWFA"}),
                ("stop_challenge", {"code": "BwAMWQASB1ROWFA"}),
            ],
            caller.calls,
        )

    def test_mcp_sdk_caller_rejects_running_event_loop_with_clear_error(self):
        caller = StubMcpSdkToolCaller(
            mcp_url="http://platform.local/mcp",
            agent_token="token-123",
        )

        async def invoke():
            with self.assertRaises(PlatformClientError) as ctx:
                caller.call_tool("list_challenges", {})
            self.assertIn("cannot run inside an existing event loop", str(ctx.exception))

        asyncio.run(invoke())


if __name__ == "__main__":
    unittest.main()
