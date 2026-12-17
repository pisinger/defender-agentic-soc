"""Offline request-contract regression checks; no Azure SDKs, tokens or tenant calls."""
import ast
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SOURCE = Path(__file__).resolve().parents[1] / "functions/defender_jobs/dispatcher_jobs.py"
NAMES = {"_setting", "_agent_full_blocked", "AgentFullBlockError", "_agent_runtime", "_run_endpoint",
         "_run_headers", "_read_run", "_poll_run", "_start_run", "_resume_run"}


class InvocationContract(unittest.TestCase):
    def setUp(self):
        tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
        isolated = ast.Module(body=[node for node in tree.body if getattr(node, "name", None) in NAMES], type_ignores=[])
        self.client = Mock()
        self.client.__enter__ = Mock(return_value=self.client)
        self.client.__exit__ = Mock(return_value=False)
        self.ns = {"os": os, "httpx": SimpleNamespace(Client=Mock(return_value=self.client)),
                   "_token": Mock(return_value="offline-token"), "time": SimpleNamespace(monotonic=lambda: 0, sleep=Mock()),
                   "RUN_TIMEOUT_SECONDS": 10, "POLL_SECONDS": 0}
        exec(compile(isolated, str(SOURCE), "exec"), self.ns)
        self.env = patch.dict(os.environ, {"AGENT_HARNESS": "agentframework", "AGENT_FULL_BLOCK": "false",
                                          "FOUNDRY_PROJECT_ENDPOINT": "https://example.test/project/"})
        self.env.start()
        self.addCleanup(self.env.stop)

    @staticmethod
    def response(http_status=200, **body):
        result = Mock(status_code=http_status)
        result.json.return_value = body
        if http_status >= 400:
            result.raise_for_status.side_effect = RuntimeError(f"HTTP {http_status}")
        return result

    def test_agentframework_start_and_poll(self):
        self.client.post.return_value = self.response(id="resp1", status="in_progress")
        self.client.get.return_value = self.response(id="resp1", status="completed")
        started = Mock()
        result = self.ns["_start_run"]("Investigate", "orchestrator", started)
        self.assertEqual(result["status"], "completed")
        started.assert_called_once_with("resp1")
        self.client.post.assert_called_once_with(
            "https://example.test/project/openai/v1/responses",
            headers={"Authorization": "Bearer offline-token", "Content-Type": "application/json"},
            json={"input": "Investigate", "background": True,
                  "agent_reference": {"name": "orchestrator", "type": "agent_reference"}})
        self.assertEqual(self.client.get.call_args.args[0], "https://example.test/project/openai/v1/responses/resp1")

    def test_copilot_conversation_start_and_poll(self):
        os.environ["AGENT_HARNESS"] = "copilot"
        self.client.post.side_effect = [self.response(id="conv1"), self.response(id="resp1", status="queued")]
        self.client.get.return_value = self.response(id="resp1", status="completed")
        self.ns["_start_run"]("Hunt", "hunter")
        calls = self.client.post.call_args_list
        base = "https://example.test/project/agents/hunter/endpoint/protocols/openai"
        self.assertEqual(calls[0].args[0], base + "/conversations")
        self.assertEqual(calls[1].args[0], base + "/responses")
        self.assertEqual(calls[1].kwargs["json"], {"input": "Hunt", "conversation": "conv1", "background": True})
        self.assertEqual(calls[1].kwargs["headers"]["Foundry-Features"], "MicrosoftCopilot=V1Preview")
        self.assertEqual(self.client.get.call_args.args[0], base + "/responses/resp1")

    def test_resume_404_falls_back_in_both_directions(self):
        for runtime, first, second in [("agentframework", "/openai/v1/", "/agents/hunter/"),
                                       ("copilot", "/agents/hunter/", "/openai/v1/")]:
            with self.subTest(runtime=runtime):
                os.environ["AGENT_HARNESS"] = runtime
                self.client.get.reset_mock()
                self.client.get.side_effect = [self.response(404), self.response(id="old", status="completed")]
                self.ns["_resume_run"]("old", "hunter")
                calls = self.client.get.call_args_list
                self.assertIn(first, calls[0].args[0])
                self.assertIn(second, calls[1].args[0])
                self.client.post.assert_not_called()

    def test_failed_post_never_falls_back(self):
        self.client.post.return_value = self.response(400)
        with self.assertRaises(RuntimeError):
            self.ns["_start_run"]("Investigate", "orchestrator")
        self.assertEqual(self.client.post.call_count, 1)
        self.client.get.assert_not_called()

    def test_resume_non404_error_never_falls_back(self):
        self.client.get.return_value = self.response(403)
        with self.assertRaises(RuntimeError):
            self.ns["_resume_run"]("old", "hunter")
        self.assertEqual(self.client.get.call_count, 1)
        self.client.post.assert_not_called()

    def test_block_during_poll_stops_requests(self):
        self.client.post.return_value = self.response(id="resp1", status="in_progress")
        self.ns["time"].sleep.side_effect = lambda _: os.environ.update(AGENT_FULL_BLOCK="true")
        with self.assertRaises(self.ns["AgentFullBlockError"]):
            self.ns["_start_run"]("Investigate", "orchestrator")
        self.client.get.assert_not_called()

    def test_invalid_runtime_and_full_block_make_no_requests(self):
        os.environ["AGENT_HARNESS"] = "typo"
        with self.assertRaises(ValueError):
            self.ns["_start_run"]("Investigate", "orchestrator")
        os.environ["AGENT_FULL_BLOCK"] = "true"
        for name, args in [("_start_run", ("Investigate", "orchestrator")), ("_resume_run", ("old", "hunter"))]:
            with self.assertRaises(self.ns["AgentFullBlockError"]):
                self.ns[name](*args)
        self.client.post.assert_not_called()
        self.client.get.assert_not_called()

    def test_legacy_aliases(self):
        for value in ("default", "framework", "AGENTFRAMEWORK"):
            os.environ["AGENT_HARNESS"] = value
            self.assertEqual(self.ns["_agent_runtime"](), "agentframework")


if __name__ == "__main__":
    unittest.main()
