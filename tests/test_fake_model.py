import json
import unittest
import urllib.error
import urllib.request

from kali_claw.fake_model import (
    FakeModelError,
    FakeModelServer,
    build_fake_model_response,
)
from kali_claw.cli import run_cli


def _request(prompt: str, tool_results: int = 0) -> dict[str, object]:
    content: list[dict[str, object]] = [{"type": "text", "text": prompt}]
    for index in range(tool_results):
        content.append(
            {
                "type": "tool_result",
                "tool_use_id": f"toolu_fake_{index + 1:04d}",
                "content": "submitted",
                "is_error": False,
            }
        )
    return {
        "model": "fake-model",
        "messages": [{"role": "user", "content": content}],
        "stream": False,
    }


class FakeModelResponseTests(unittest.TestCase):
    def test_recon_prompt_returns_brokered_tool_call(self):
        prompt = "# kali-claw Stage Prompt\n\n- Stage: `recon`\n- Human approval: `not-required`\n"
        response, record = build_fake_model_response(_request(prompt), cli_prefix="kali-claw")
        block = response["content"][0]
        assert isinstance(block, dict)
        self.assertEqual(block["type"], "tool_use")
        self.assertEqual(block["name"], "Bash")
        command = block["input"]["command"]
        assert isinstance(command, str)
        self.assertTrue(command.startswith("kali-claw artifact submit"))
        self.assertIn("--destination recon/recon-report.md", command)
        self.assertIn("--stage recon", command)
        self.assertNotIn("--human-approval", command)
        self.assertEqual(record.response_kind, "tool_call")
        self.assertEqual(record.destination, "recon/recon-report.md")

    def test_tool_results_advance_to_next_required_artifact_then_final_text(self):
        prompt = "# kali-claw Stage Prompt\n\n- Stage: `recon`\n- Human approval: `not-required`\n"
        first, _ = build_fake_model_response(_request(prompt, 0), cli_prefix="kali-claw")
        second, _ = build_fake_model_response(_request(prompt, 1), cli_prefix="kali-claw")
        final, final_record = build_fake_model_response(_request(prompt, 2), cli_prefix="kali-claw")
        first_block = first["content"][0]
        second_block = second["content"][0]
        final_block = final["content"][0]
        assert isinstance(first_block, dict)
        assert isinstance(second_block, dict)
        assert isinstance(final_block, dict)
        self.assertIn("assets/asset-inventory.json", second_block["input"]["command"])
        self.assertEqual(final_block["type"], "text")
        self.assertEqual(final_record.response_kind, "final")

    def test_high_risk_prompt_carries_human_approval(self):
        prompt = (
            "# kali-claw Stage Prompt\n\n"
            "- Stage: `exploitation`\n"
            "- Human approval: `approval-123`\n"
        )
        response, _ = build_fake_model_response(_request(prompt), cli_prefix="kali-claw")
        command = response["content"][0]["input"]["command"]
        assert isinstance(command, str)
        self.assertIn("--human-approval approval-123", command)

    def test_unknown_stage_is_rejected(self):
        prompt = "# kali-claw Stage Prompt\n\n- Stage: `not-a-stage`\n"
        with self.assertRaises(FakeModelError):
            build_fake_model_response(_request(prompt), cli_prefix="kali-claw")

    def test_server_rejects_non_loopback_bind_host(self):
        with self.assertRaises(FakeModelError):
            FakeModelServer(host="0.0.0.0")

    def test_cli_rejects_non_loopback_bind_host(self):
        self.assertEqual(
            run_cli(["fake-model", "serve", "--host", "0.0.0.0"]),
            2,
        )

    def test_prompt_without_stage_returns_plain_text(self):
        response, record = build_fake_model_response(_request("ping"), cli_prefix="kali-claw")
        self.assertEqual(response["content"][0]["type"], "text")
        self.assertIsNone(record.stage)


class FakeModelServerTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeModelServer(api_key="dummy-key", cli_prefix="kali-claw")
        try:
            self.base_url = self.server.start()
        except PermissionError:
            self.skipTest("loopback bind is unavailable in this environment")
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def tearDown(self):
        self.server.stop()

    def _post(self, body: dict[str, object], headers: dict[str, str]):
        payload = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            self.base_url + "/v1/messages",
            data=payload,
            headers={"Content-Type": "application/json", **headers},
            method="POST",
        )
        with self.opener.open(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def test_health_endpoint(self):
        with self.opener.open(self.base_url + "/healthz", timeout=5) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(json.loads(response.read())["status"], "ok")

    def test_authorized_message_returns_tool_call_and_sanitized_record(self):
        prompt = "# kali-claw Stage Prompt\n\n- Stage: `recon`\n- Human approval: `not-required`\n"
        status, response = self._post(
            _request(prompt), {"x-api-key": "dummy-key"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["content"][0]["type"], "tool_use")
        records = self.server.records()
        self.assertEqual(len(records), 1)
        self.assertNotIn("dummy-key", json.dumps(records))
        self.assertNotIn(prompt, json.dumps(records))

    def test_missing_credential_is_rejected(self):
        prompt = "# kali-claw Stage Prompt\n\n- Stage: `recon`\n- Human approval: `not-required`\n"
        with self.assertRaises(urllib.error.HTTPError) as context:
            self._post(_request(prompt), {})
        self.assertEqual(context.exception.code, 401)
        context.exception.close()

    def test_unknown_endpoint_is_rejected(self):
        request = urllib.request.Request(self.base_url + "/v1/unknown", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as context:
            self.opener.open(request, timeout=5)
        self.assertEqual(context.exception.code, 404)
        context.exception.close()


if __name__ == "__main__":
    unittest.main()
