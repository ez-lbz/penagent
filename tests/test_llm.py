import unittest

from penagent.llm import LlmClient, LlmClientError, LlmConfig


class FakeChatTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, url, headers, payload, timeout_seconds):
        self.calls.append(
            {
                "url": url,
                "headers": headers,
                "payload": payload,
                "timeout_seconds": timeout_seconds,
            }
        )
        if not self.responses:
            raise AssertionError("unexpected chat request")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


class LlmClientTests(unittest.TestCase):
    def test_chat_uses_openai_compatible_request_shape(self):
        transport = FakeChatTransport(
            responses=[
                {
                    "choices": [
                        {
                            "message": {
                                "content": '{"tool_name":"browser"}',
                            }
                        }
                    ]
                }
            ]
        )
        client = LlmClient(
            LlmConfig(
                base_url="https://tokenhub.tencentmaas.com/v1",
                api_key="sk-test",
                model="ep-jsc7o0kw",
                timeout_seconds=9.5,
                temperature=0.2,
            ),
            transport=transport,
        )

        content = client.chat(
            system_prompt="system prompt",
            user_prompt="user prompt",
        )

        self.assertEqual('{"tool_name":"browser"}', content)
        self.assertEqual("https://tokenhub.tencentmaas.com/v1/chat/completions", transport.calls[0]["url"])
        self.assertEqual("Bearer sk-test", transport.calls[0]["headers"]["Authorization"])
        self.assertEqual("application/json", transport.calls[0]["headers"]["Content-Type"])
        self.assertEqual("ep-jsc7o0kw", transport.calls[0]["payload"]["model"])
        self.assertEqual(0.2, transport.calls[0]["payload"]["temperature"])
        self.assertEqual(9.5, transport.calls[0]["timeout_seconds"])
        self.assertEqual(
            [
                {"role": "system", "content": "system prompt"},
                {"role": "user", "content": "user prompt"},
            ],
            transport.calls[0]["payload"]["messages"],
        )

    def test_chat_raises_when_response_has_no_message_content(self):
        transport = FakeChatTransport(responses=[{"choices": []}])
        client = LlmClient(
            LlmConfig(
                base_url="https://tokenhub.tencentmaas.com/v1",
                api_key="sk-test",
                model="ep-jsc7o0kw",
            ),
            transport=transport,
        )

        with self.assertRaises(LlmClientError) as ctx:
            client.chat(system_prompt="system", user_prompt="user")

        self.assertIn("missing message content", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
