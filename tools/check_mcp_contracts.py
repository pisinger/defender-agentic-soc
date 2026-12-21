"""Local MCP regression checks using real Function registrations and mocked upstreams.

Run with the Function requirements installed. No keys, tokens or tenant calls are used.
Optional PostgreSQL integration checks use MCP_TEST_POSTGRES_DSN (local test database only).
"""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, Mock, patch
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp/defender"))
os.environ["APP_ROLE"] = "mcp"
import httpx
import function_app as f
import shared_state as state
import schema_migrations
from schema_version import SCHEMA_VERSION


REGISTERED = {fn.get_function_name(): fn for fn in f.app.get_functions()}


class CacheContracts(unittest.TestCase):
    def key(self, args, tool="run_hunting_query"):
        return f._args_key(tool, args)[0]

    def test_literal_and_comment_whitespace_is_semantic(self):
        pairs = [('print value="a  b"', 'print value="a b"'),
                 ('print x=1 // comment\n| take 1', 'print x=1 // comment | take 1')]
        for a, b in pairs:
            self.assertNotEqual(self.key({"query": a}), self.key({"query": b}))

    def test_email_windows_and_limit_are_part_of_identity(self):
        for tool in ("search_analyzed_emails", "get_reported_email"):
            base = {"network_message_id": "example", "internet_message_id": "<example@test.invalid>",
                    "start_time": "2026-01-01T00:00:00Z", "end_time": "2026-01-02T00:00:00Z", "top": 1}
            for name, value in (("start_time", "2026-01-01T01:00:00Z"),
                                ("end_time", "2026-01-03T00:00:00Z"), ("top", 2)):
                self.assertNotEqual(self.key(base, tool), self.key({**base, name: value}, tool))

    def test_named_query_revision_and_parameter_forms(self):
        query = {"id": "fixture", "default_hours": 1, "max_hours": 24,
                 "params": {"name": {"type": "text"}}, "kql": "print name={name}, start={start}, end={end}"}
        with patch.dict(f.query_catalog.CATALOG, {"fixture": query}):
            a = {"query_id": "fixture", "params": '{"name":"example"}'}
            b = {"query_id": "fixture", "params_object": {"name": "example"}}
            before = self.key(a, "run_named_query")
            self.assertEqual(before, self.key(b, "run_named_query"))
            query["kql"] += " | take 1"
            self.assertNotEqual(before, self.key(a, "run_named_query"))


class RegistrationContracts(unittest.IsolatedAsyncioTestCase):
    def test_schema_handler_binding_consistency(self):
        tools = {t["name"]: t for t in f.TOOLS}
        self.assertEqual(len(tools), len(f.TOOLS))
        self.assertEqual(set(tools), set(f.HANDLERS))
        for name, tool in tools.items():
            binding = REGISTERED[name].get_bindings_dict()["bindings"][0]
            self.assertEqual(binding["type"], "mcpToolTrigger")
            self.assertEqual(binding["name"], "context")
            self.assertEqual(binding["toolName"], name)
            props = {p["propertyName"]: p for p in json.loads(binding["toolProperties"])}
            schema = tool["inputSchema"]
            self.assertEqual(set(props), set(schema["properties"]))
            self.assertEqual({k for k, v in props.items() if v["isRequired"]}, set(schema.get("required", [])))
            for field, spec in schema["properties"].items():
                self.assertEqual(props[field]["isArray"], spec["type"] == "array")

    async def test_invalid_contexts_cannot_reach_run_or_cache(self):
        call = REGISTERED["run_hunting_query"].get_user_function()
        with patch.object(f, "_begin_run", AsyncMock()) as begin, patch.object(f, "_from_memory", AsyncMock()) as memory:
            bad = [None, [], False, 0, '[]', 'null', '{',
                   *({"arguments": value} for value in (None, [], "", 0, False)),
                   {"transport": []}, {"transport": {"properties": []}},
                   {"transport": {"properties": {"headers": []}}}]
            for payload in bad:
                with self.subTest(payload=payload):
                    self.assertIn("error", json.loads(await call(payload)))
            begin.assert_not_awaited()
            memory.assert_not_awaited()

    async def test_invalid_named_query_does_not_hit_cache(self):
        call = REGISTERED["run_named_query"].get_user_function()
        run = {"trace_id": "fixture-run", "scenario": "fixture", "incident_id": None}
        with patch.object(f, "_from_memory", AsyncMock()) as memory, \
             patch.object(f, "_begin_run", AsyncMock(return_value=run)), \
             patch.object(f, "_memory_scope", return_value="fixture-tenant"), \
             patch.dict(os.environ, {"MCP_TENANT_SCOPE": "fixture-tenant"}), \
             patch.object(state, "enabled", return_value=True), patch.object(state, "tool_failure_record") as record, \
             patch.object(state, "record_step") as step:
            result = json.loads(await call({"arguments": {"query_id": "missing-fixture"}}))
            self.assertIn("error", result)
            memory.assert_not_awaited()
            record.assert_called_once()
            self.assertEqual(record.call_args.kwargs["failure_kind"], "validation")
            self.assertTrue(record.call_args.kwargs["failure_code"])
            step.assert_called_once()
            self.assertIsNone(step.call_args.args[3])
            self.assertEqual(step.call_args.args[4], "error")
            self.assertIsNone(step.call_args.args[7])

    async def test_actual_registered_handler_returns_success_and_safe_failure(self):
        call = REGISTERED["run_hunting_query"].get_user_function()
        args = {"query": "DeviceEvents | where Timestamp > ago(1h)", "row_limit": 1}
        with patch.object(f, "_begin_run", AsyncMock(return_value=None)), \
             patch.object(f, "_hunt", AsyncMock(return_value={"Results": [{"value": 1}], "Schema": []})):
            self.assertEqual(json.loads(await call({"arguments": args}))["result_count"], 1)
        response = httpx.Response(503, request=httpx.Request("POST", f.GRAPH_V1 + "/security/runHuntingQuery"),
                                  json={"error": {"message": "private upstream payload"}})
        with patch.object(f, "_begin_run", AsyncMock(return_value=None)), \
             patch.object(f, "_hunt", AsyncMock(side_effect=httpx.HTTPStatusError("failure", request=response.request, response=response))), \
             patch.object(state, "enabled", return_value=False):
            result = json.loads(await call({"arguments": args}))
            self.assertIn("503", result["error"])
            self.assertNotIn("private", json.dumps(result))

    async def test_handler_error_result_is_not_successful_evidence(self):
        app = f.func.FunctionApp()
        handler = AsyncMock(return_value={"error": "Fixture coverage gap"})
        tool = {"name": "fixture_error", "description": "Offline fixture", "inputSchema": {"type": "object", "properties": {}}}
        with patch.object(f, "app", app), patch.dict(f.HANDLERS, {"fixture_error": handler}):
            f._register_tool(tool)
        call = app.get_functions()[0].get_user_function()
        with patch.object(f, "_begin_run", AsyncMock(return_value=None)), \
             patch.object(f, "_record", AsyncMock()) as record, patch.object(state, "enabled", return_value=False):
            result = json.loads(await call({"arguments": {}}))
            self.assertEqual(result["error"], "Fixture coverage gap")
            self.assertIsNone(record.call_args.args[4])

    def test_jobs_role_does_not_register_mcp_tools(self):
        code = ("import function_app; fs=function_app.app.get_functions(); "
                "assert fs; assert not any(b['type']=='mcpToolTrigger' for f in fs "
                "for b in f.get_bindings_dict()['bindings'])")
        env = {**os.environ, "APP_ROLE": "jobs", "PYTHONPATH": str(ROOT / "mcp/defender")}
        subprocess.run([sys.executable, "-c", code], env=env, check=True, capture_output=True, timeout=30)


class RetryContracts(unittest.IsolatedAsyncioTestCase):
    def response(self, status, headers=None):
        return httpx.Response(status, headers=headers, request=httpx.Request("GET", "https://example.invalid"))

    def test_retry_after_seconds_dates_and_bad_headers(self):
        self.assertEqual(f._retry_after(self.response(429, {"Retry-After": "120"}), 1), 120)
        future = datetime.now(timezone.utc) + timedelta(seconds=120)
        wait = f._retry_after(self.response(429, {"Retry-After": future.strftime("%a, %d %b %Y %H:%M:%S GMT")}), 1)
        self.assertTrue(118 <= wait <= 121)
        for value in ("", "garbage", "NaN", "inf"):
            self.assertGreaterEqual(f._retry_after(self.response(429, {"Retry-After": value}), 1), 0)

    async def test_long_retry_after_returns_without_early_retry(self):
        client = AsyncMock()
        client.request.return_value = self.response(429, {"Retry-After": "120"})
        with patch.object(f.httpx, "AsyncClient") as factory, patch.object(f.asyncio, "sleep", AsyncMock()) as sleep:
            factory.return_value.__aenter__.return_value = client
            result = await f._send("GET", "https://example.invalid")
            self.assertEqual(result.status_code, 429)
            client.request.assert_awaited_once()
            sleep.assert_not_awaited()

    async def test_total_deadline_cancels_slow_attempt(self):
        async def slow(*args, **kwargs):
            await asyncio.sleep(10)
        client = AsyncMock()
        client.request.side_effect = slow
        with patch.object(f.httpx, "AsyncClient") as factory, patch.object(f, "UPSTREAM_DEADLINE_SECONDS", 0.02):
            factory.return_value.__aenter__.return_value = client
            with self.assertRaises(TimeoutError):
                await f._send("GET", "https://example.invalid")
            client.request.assert_awaited_once()

    async def test_writes_are_not_retried(self):
        client = AsyncMock()
        client.request.return_value = self.response(503)
        with patch.object(f.httpx, "AsyncClient") as factory:
            factory.return_value.__aenter__.return_value = client
            await f._send("POST", "https://example.invalid", retry_statuses=set())
            client.request.assert_awaited_once()

    async def test_hunt_deadline_releases_admission(self):
        async def slow(*args, **kwargs):
            await asyncio.sleep(10)
        with patch.object(state, "acquire_admission", return_value=("slot", "owner")), \
             patch.object(state, "release_admission") as release, \
             patch.object(f, "_graph_v1", side_effect=slow), patch.object(f, "UPSTREAM_DEADLINE_SECONDS", 0.02):
            with self.assertRaises(TimeoutError):
                await f._hunt("fixture")
            release.assert_called_once_with(("slot", "owner"))
        self.assertGreater(f.HUNT_ADMISSION_SECONDS, f.HUNT_UPSTREAM_SECONDS)

    async def test_cancel_during_admission_collects_and_releases_slot(self):
        import threading
        started, proceed = threading.Event(), threading.Event()
        def acquire(*args):
            started.set()
            proceed.wait(2)
            return ("slot", "owner")
        with patch.object(state, "acquire_admission", side_effect=acquire), \
             patch.object(state, "release_admission") as release:
            task = asyncio.create_task(f._hunt("fixture"))
            await asyncio.to_thread(started.wait, 2)
            task.cancel()
            proceed.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
            release.assert_called_once_with(("slot", "owner"))


class ColdStartContracts(unittest.IsolatedAsyncioTestCase):
    """PostgreSQL cold start: best-effort state may skip, write gates and run registration never do."""

    def tearDown(self):
        state._unready_until = 0.0
        state._ever_connected = False

    def _unready(self):
        state._unready_until = state.time.monotonic() + 30

    def test_best_effort_skips_but_gates_still_wait(self):
        self._unready()
        calls = []

        @contextmanager
        def fake_connection():
            calls.append("connection")
            raise RuntimeError("database reached")
            yield

        with patch.object(state, "enabled", return_value=True), patch.object(state, "connection", fake_connection):
            for fn, args in ((state.cache_get, ("k",)), (state.find_recent_step, ("scope", "t", "tool", "h", 60))):
                with self.assertRaises(state.StateUnavailable):
                    fn(*args)
            with self.assertRaises(state.StateUnavailable):
                state.try_lease("admission:x:0", "o", 10, best_effort=True)
            self.assertEqual(calls, [])
            # Leases for jobs, run registration and write reservations go to the database despite the window.
            for fn, args in ((state.try_lease, ("job", "o", 10)),
                             (state.run_touch, ("scope", "trace", "agent", "1", None, "s", None)),
                             (state.reserve_write, ("scope", "tool", "op", "run", 1, 60)),
                             (state.record_step, ("trace", "tool", "h", None, "ok", False, 0, None, 1))):
                with self.assertRaises(RuntimeError) as ctx:
                    fn(*args)
                self.assertNotIsInstance(ctx.exception, state.StateUnavailable)
        self.assertEqual(len(calls), 4)

    def test_window_opens_only_before_first_successful_checkout(self):
        class PoolTimeout(Exception):
            pass

        class Pool:
            fail = True

            @contextmanager
            def connection(self):
                if self.fail:
                    raise PoolTimeout("checkout")
                yield object()

            def get_stats(self):
                return {}

        pool = Pool()
        with self.assertRaises(PoolTimeout):
            with state._instrumented_connection(pool):
                pass
        self.assertFalse(state.best_effort_ready())       # cold start: window open
        pool.fail = False
        with state._instrumented_connection(pool):
            pass
        self.assertTrue(state.best_effort_ready())        # first success closes it for good
        pool.fail = True
        with self.assertRaises(PoolTimeout):
            with state._instrumented_connection(pool):
                pass
        self.assertTrue(state.best_effort_ready())        # busy healthy pool never opens it

    async def test_reuse_hit_survives_skipped_ledger_row(self):
        step = {"step_id": 1, "result": {"ok": True}, "created_at": "2026-12-09T00:00:00Z", "trace_id": "t", "age_seconds": 5}
        run = {"incident_id": "1", "trace_id": "t"}
        with patch.dict(os.environ, {"MCP_TENANT_SCOPE": "scope"}), \
             patch.object(f, "_reuse_ttl", return_value=60), \
             patch.object(state, "run_force_refresh", return_value=False), \
             patch.object(state, "find_reusable_step", return_value=step), \
             patch.object(state, "record_step", side_effect=state.StateUnavailable("x")):
            text = await f._from_memory(run, "get_incident", {"incident_id": "1"})
        self.assertIsNotNone(text)

    async def test_force_refresh_run_skips_reuse(self):
        step = {"step_id": 1, "result": {"ok": True}, "created_at": "2026-12-09T00:00:00Z", "trace_id": "t", "age_seconds": 5}
        run = {"incident_id": "1", "trace_id": "t"}
        with patch.dict(os.environ, {"MCP_TENANT_SCOPE": "scope"}), \
             patch.object(f, "_reuse_ttl", return_value=60), \
             patch.object(state, "run_force_refresh", return_value=True), \
             patch.object(state, "find_reusable_step", return_value=step) as find:
            self.assertIsNone(await f._from_memory(run, "get_incident", {"incident_id": "1"}))
            self.assertIsNone(await f._from_memory({**run, "force_refresh": True}, "get_incident", {"incident_id": "1"}))
        find.assert_not_called()

    def test_fallback_only_for_connection_errors_in_mcp_app(self):
        class PoolTimeout(Exception):
            pass
        self.assertTrue(f._admission_fallback_allowed(state.StateUnavailable("x")))
        self.assertTrue(f._admission_fallback_allowed(PoolTimeout("x")))
        self.assertFalse(f._admission_fallback_allowed(TimeoutError("Shared graph_hunting admission limit reached")))
        self.assertFalse(f._admission_fallback_allowed(ValueError("x")))
        with patch.object(f, "APP_ROLE", "jobs"):
            self.assertFalse(f._admission_fallback_allowed(state.StateUnavailable("x")))

    async def test_hunt_runs_on_local_slot_when_admission_unreachable(self):
        graph = AsyncMock(return_value={"results": [{"a": 1}], "schema": []})
        with patch.object(state, "acquire_admission", side_effect=state.StateUnavailable("x")), \
             patch.object(state, "release_admission") as release, patch.object(f, "_graph_v1", graph):
            result = await f._hunt("fixture")
        self.assertEqual(result["Results"], [{"a": 1}])
        release.assert_not_called()
        self.assertFalse(f._ADMISSION_FALLBACK.locked())

    async def test_full_shared_limit_does_not_fall_back(self):
        graph = AsyncMock()
        with patch.object(state, "acquire_admission", side_effect=TimeoutError("limit reached")), \
             patch.object(f, "_graph_v1", graph):
            with self.assertRaises(TimeoutError):
                await f._hunt("fixture")
        graph.assert_not_awaited()


def _family_alert(alert_id, minute, evidence=("deviceEvidence", "processEvidence"), extra=()):
    entities = [{"kind": "device", "deviceDnsName": "pc01", "roles": ["impacted"]}] + list(extra)
    return {"id": alert_id, "title": "Suspicious_Scheduled_Task_Activity", "severity": "medium", "status": "new",
            "category": "Execution", "classification": None, "determination": None,
            "serviceSource": "microsoftSentinel", "detectionSource": "scheduledAlerts",
            "createdDateTime": (datetime(2026, 12, 9, 7, 0, tzinfo=timezone.utc) + timedelta(minutes=minute)).isoformat(),
            "mitreTechniques": ["T1053"], "evidence_count": 2, "entity_definition_count": 0,
            "entity_sources": ["alert evidence"], "entity_set_complete": True, "evidence_types": list(evidence),
            "entities": entities}


class AlertFamilyContracts(unittest.IsolatedAsyncioTestCase):
    def incident(self):
        alerts = [_family_alert(f"sn{i:03d}", i) for i in range(85)]
        alerts.append(_family_alert("sn-outlier", 50, evidence=("deviceEvidence", "fileEvidence")))
        alerts.append(_family_alert("sn-extra", 51, extra=[{"kind": "file", "sha256": "a" * 64}]))
        single = _family_alert("da-single", 3)
        single["title"] = "Other detector"
        alerts.append(single)
        return {"id": "6817", "alerts": alerts, "entities": f._incident_entities(alerts)}

    def test_every_alert_id_exactly_once_and_outliers_full(self):
        incident = self.incident()
        families = f._alert_families(incident["alerts"])
        alerts, view = f._grouped_alert_view(incident["alerts"], families)
        member_ids = [str(r["id"]) for fam in view for r in fam["members"]]
        shown = [a["id"] for a in alerts] + member_ids
        self.assertEqual(sorted(shown), sorted(a["id"] for a in incident["alerts"]))
        self.assertEqual(len(shown), len(set(shown)))
        self.assertEqual(sorted(a["id"] for a in alerts), ["da-single", "sn-outlier"])
        self.assertEqual(view[0]["outlier_alert_ids"], ["sn-outlier"])
        extra = next(r for r in view[0]["members"] if r["id"] == "sn-extra")
        self.assertEqual(extra["extra_entities"][0]["kind"], "file")
        self.assertNotIn("alert_ids", view[0])
        entities = f._grouped_entity_index(incident["entities"], view)
        device = next(e for e in entities if e["kind"] == "device")
        self.assertEqual(device["alert_count"], 88)
        self.assertEqual(device["family_ids"], [view[0]["family_id"]])
        self.assertLess(len(json.dumps([alerts, view, entities])), len(json.dumps([incident["alerts"], incident["entities"]])) / 3)

    def test_family_id_stable_when_alerts_are_added(self):
        incident = self.incident()
        before = f._alert_families(incident["alerts"])[0]["family_id"]
        later = _family_alert("sn-later", 90)            # joins the same cluster after its anchor
        other = _family_alert("x-other", 5)
        other["title"] = "Unrelated"
        after = {fam["family_id"] for fam in f._alert_families([later, other] + incident["alerts"])}
        self.assertIn(before, after)
        earlier = _family_alert("sn-early", -10)        # re-anchors: new ID, same digest (stale IDs expand by digest)
        moved = {fam["family_id"] for fam in f._alert_families([earlier] + incident["alerts"])}
        self.assertNotIn(before, moved)
        self.assertEqual({i.split("-")[1] for i in moved}, {before.split("-")[1]})
        self.assertRegex(before, r"^AF-[0-9a-f]{10}-[0-9a-f]{6}$")

    async def test_family_tokens_expand_and_unknown_stays_uncovered(self):
        incident = self.incident()
        family_id = f._alert_families(incident["alerts"])[0]["family_id"]
        with patch.object(f, "_incident", AsyncMock(return_value=incident)):
            ids, unknown = await f._expand_family_tokens("6817", [f"family:{family_id}", "da-single", "family:AF-0000000000-000000"])
        self.assertIn("sn000", ids)
        self.assertIn("sn-outlier", ids)            # outliers are members too
        self.assertIn("da-single", ids)
        self.assertEqual(unknown, ["family:AF-0000000000-000000"])
        self.assertIn("family:AF-0000000000-000000", ids)  # never silently dropped: a non-empty list blocks closing
        with patch.object(f, "_incident", AsyncMock(side_effect=RuntimeError("graph"))):
            ids, unknown = await f._expand_family_tokens("6817", [f"family:{family_id}"])
        self.assertEqual(ids, [f"family:{family_id}"])

    async def test_exact_token_covers_its_cluster_and_stale_token_covers_all(self):
        incident = self.incident()
        later = [_family_alert(f"sn-late{i}", 300 + i) for i in range(3)]      # second 2-hour cluster, same signature
        alerts = incident["alerts"] + later
        families = f._alert_families(alerts)
        late_id = next(fam["family_id"] for fam in families if "sn-late0" in fam["alert_ids"])
        early_id = next(fam["family_id"] for fam in families if "sn000" in fam["alert_ids"])
        self.assertEqual(late_id.split("-")[1], early_id.split("-")[1])
        with patch.object(f, "_incident", AsyncMock(return_value={"alerts": alerts})):
            exact, unknown = await f._expand_family_tokens("6817", [f"family:{late_id}"])
            stale, _ = await f._expand_family_tokens("6817", [f"family:AF-{late_id.split('-')[1]}-000000"])
            old, _ = await f._expand_family_tokens("6817", [f"family:AF-{late_id.split('-')[1]}-2"])
        self.assertEqual(unknown, [])
        self.assertEqual(sorted(exact), ["sn-late0", "sn-late1", "sn-late2"])
        for ids in (stale, old):
            self.assertIn("sn000", ids)
            self.assertIn("sn-late0", ids)
        changed = json.loads(json.dumps(incident["alerts"]))
        for alert in changed:
            alert["entities"][0]["verdict"] = "malicious"
        self.assertIn(early_id, {fam["family_id"] for fam in f._alert_families(changed)})

    async def test_exact_token_keeps_enriched_member_and_collision_uses_digest(self):
        alerts = self.incident()["alerts"]
        family_id = f._alert_families(alerts)[0]["family_id"]
        enriched = json.loads(json.dumps(alerts))
        enriched[-1]["entities"].append({"kind": "ip", "identity": "203.0.113.9"})
        enriched[-1]["entity_set_complete"] = True
        with patch.object(f, "_incident", AsyncMock(return_value={"alerts": enriched})):
            ids, _ = await f._expand_family_tokens("6817", [f"family:{family_id}"])
        self.assertEqual(sorted(ids), sorted(f._alert_families(alerts)[0]["alert_ids"]))
        self.assertNotIn(enriched[-1]["id"], next(x for x in f._alert_families(enriched) if x["family_id"] == family_id)["alert_ids"])
        fams = f._alert_families(alerts)
        twin = dict(fams[0], alert_ids=["sn-twin"])
        with patch.object(f, "_incident", AsyncMock(return_value={"alerts": alerts})), \
                patch.object(f, "_alert_families", return_value=fams + [twin]):
            ids, unknown = await f._expand_family_tokens("6817", [f"family:{family_id}"])
        self.assertEqual(unknown, [])
        self.assertIn("sn-twin", ids)
        self.assertIn(alerts[0]["id"], ids)

    async def test_get_incident_shapes(self):
        incident = self.incident()
        patches = (patch.object(f, "_resolve_incident", AsyncMock(return_value=("6817", None, None))),
                   patch.object(f, "_link_run_incident", AsyncMock()),
                   patch.object(f, "_incident_map", AsyncMock(return_value=None)))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        with patch.object(f, "_incident", AsyncMock(side_effect=lambda _i: json.loads(json.dumps(incident)))):
            grouped = await f.get_incident({"incident_id": "6817"})
            full = await f.get_incident({"incident_id": "6817", "alert_detail": "full"})
            family_id = grouped["incident"]["alert_families"][0]["family_id"]
            one = await f.get_incident({"incident_id": "6817", "alert_detail": "full", "family_id": family_id})
            with self.assertRaises(ValueError):
                await f.get_incident({"incident_id": "6817", "family_id": family_id})
        self.assertEqual(grouped["alert_view"], "grouped")
        self.assertEqual(grouped["incident"]["alert_count"], 88)
        self.assertEqual(len(full["incident"]["alerts"]), 88)
        self.assertEqual(len(one["incident"]["alerts"]), 87)
        self.assertLess(len(json.dumps(grouped)), len(json.dumps(full)) / 3)

    async def test_incident_memo_is_call_scoped(self):
        live = AsyncMock(return_value={"alerts": []})
        with patch.object(f, "_incident_live", live):
            token = f._INCIDENT_MEMO.set({})
            try:
                await f._incident("1")
                await f._incident("1")
            finally:
                f._INCIDENT_MEMO.reset(token)
            await f._incident("1")
        self.assertEqual(live.await_count, 2)


class ContinuationContracts(unittest.IsolatedAsyncioTestCase):
    RUN = {"trace_id": "otel:ps-device-investigation", "a2a": True, "scenario": "ps-device-investigation"}

    async def test_context_rebuilds_queries_schema_and_families(self):
        alerts = AlertFamilyContracts().incident()["alerts"]
        steps = [("list_queries", {"search_query": "device_"}), ("list_queries", {"query_ids": ["device_context"]}),
                 ("get_data_source_schema", {"tables": ["DeviceInfo"]})]
        with patch.object(f.shared_state, "run_step_args", return_value=steps), \
                patch.object(f, "list_queries", AsyncMock(return_value={"queries": ["q"]})) as lq, \
                patch.object(f, "get_data_source_schema", AsyncMock(return_value={"tables": ["t"]})), \
                patch.object(f, "_incident", AsyncMock(return_value={"alerts": alerts})):
            ctx = await f._continuation_context("6817", self.RUN)
        lq.assert_awaited_once_with({"query_ids": ["device_context"]})
        self.assertEqual(set(ctx), {"queries", "schema", "alert_families"})
        self.assertEqual(ctx["alert_families"]["alert_count"], len(alerts))
        self.assertEqual([a["id"] for a in ctx["alert_families"]["single_alerts"]], ["da-single"])

    async def test_context_is_best_effort(self):
        with patch.object(f.shared_state, "run_step_args", side_effect=RuntimeError), \
                patch.object(f, "_incident", AsyncMock(side_effect=RuntimeError)):
            self.assertEqual(await f._continuation_context("6817", self.RUN), {})

    async def test_repeat_call_after_final_result_is_short_circuited(self):
        final = {"trace_id": self.RUN["trace_id"], "state": "completed", "updated_at": "t",
                 "payload": {"proposal": {"status": "x", "continuation": {"needed": False}}, "findings": {}}}
        with patch.object(f.shared_state, "get_checkpoint", return_value=final):
            got = await f._answered_in_orchestration("s", "6817", "sc", self.RUN)
            self.assertEqual(got["status"], "answered_in_this_orchestration")
            self.assertIsNone(await f._answered_in_orchestration("s", "6817", "sc", {**self.RUN, "a2a": False}))
            self.assertIsNone(await f._answered_in_orchestration("s", "6817", "sc", {**self.RUN, "trace_id": "other:x"}))
        open_ = json.loads(json.dumps(final))
        open_["payload"]["proposal"]["continuation"]["needed"] = True
        with patch.object(f.shared_state, "get_checkpoint", return_value=open_):
            self.assertIsNone(await f._answered_in_orchestration("s", "6817", "sc", self.RUN))

    async def test_kql_bound_error_names_accepted_shapes_and_keeps_code(self):
        with patch.object(f, "_hunting_schema_catalog_cached",
                          AsyncMock(return_value={"DeviceEvents": {"columns": [{"name": "Timestamp", "type": "datetime"}]}})):
            with self.assertRaises(ValueError) as err:
                await f.run_hunting_query({"query": "DeviceEvents | take 5"})
        self.assertIn("ago(7d)", str(err.exception))
        self.assertEqual(f._validation_failure_code("run_hunting_query", err.exception), "query_validation_failed")


class IncidentMapContracts(unittest.IsolatedAsyncioTestCase):
    async def test_miss_is_cached_and_served_from_cache(self):
        with patch.object(f.shared_state, "enabled", return_value=True), \
                patch.object(f.shared_state, "cache_get", return_value=None), \
                patch.object(f.shared_state, "cache_put") as put, \
                patch.object(f, "_hunt", AsyncMock(return_value={"Results": []})):
            self.assertIsNone(await f._incident_map("sentinel_number", "6817"))
        put.assert_called_once_with("incident-map:sentinel_number:6817", {}, f.INCIDENT_MAP_MISS_TTL)
        with patch.object(f.shared_state, "enabled", return_value=True), \
                patch.object(f.shared_state, "cache_get", return_value={"payload": {}}), \
                patch.object(f, "_hunt", AsyncMock(side_effect=AssertionError("no live lookup"))):
            self.assertIsNone(await f._incident_map("sentinel_number", "6817", use_miss_cache=True))
        row = {"Results": [{"IncidentNumber": 6817, "IncidentName": "n", "ProviderIncidentId": "1",
                            "ProviderName": "Microsoft XDR"}]}
        with patch.object(f.shared_state, "enabled", return_value=True), \
                patch.object(f.shared_state, "cache_get", return_value={"payload": {}}), \
                patch.object(f.shared_state, "cache_put"), \
                patch.object(f, "_hunt", AsyncMock(return_value=row)):
            self.assertEqual((await f._incident_map("sentinel_number", "6817"))["defender_incident_id"], "1")

    async def test_ambiguity_check_is_time_boxed_for_existing_defender_incident(self):
        async def slow(*_):
            await asyncio.sleep(5)
        with patch.object(f, "_incident", AsyncMock(return_value={"id": "6817"})), \
                patch.object(f, "_incident_map", side_effect=slow), \
                patch.object(f, "INCIDENT_AMBIGUITY_SECONDS", 0.05):
            started = asyncio.get_running_loop().time()
            incident_id, mapping, note = await f._resolve_incident("6817")
        self.assertEqual((incident_id, mapping, note), ("6817", None, None))
        self.assertLess(asyncio.get_running_loop().time() - started, 1)
        for task in list(f._BACKGROUND_LOOKUPS):
            task.cancel()


class A2ADeadlineContracts(unittest.IsolatedAsyncioTestCase):
    def test_deadline_settings(self):
        self.assertIn("match_threat_indicators", f.A2A_DEADLINE_TOOLS)
        self.assertNotIn("run_hunting_query", f.A2A_DEADLINE_TOOLS)     # hunting has its own pending answer
        self.assertTrue(issubclass(f.A2ABudgetExhausted, ValueError))
        self.assertEqual(f._validation_failure_code("match_threat_indicators",
                                                    f.A2ABudgetExhausted(f.A2A_DEADLINE_ERROR)), "a2a_time_budget_exhausted")


class HandoffContracts(unittest.TestCase):
    def test_budget_texts_carry_the_handoff_rule(self):
        self.assertIn("400 words", f.A2A_BUDGET_ERROR)
        self.assertIn("JSON block once", f.A2A_BUDGET_ERROR)
        note = json.loads(f._with_run_budget(json.dumps({"ok": True}), 120))["run_budget"]["note"]
        self.assertIn("400 words", note)

    def test_orchestrator_is_never_an_a2a_specialist(self):
        policy = lambda sc: {"incident_write": "orchestrator"} if "orchestrator" in sc else {}
        self.enterContext(patch.object(f.scenarios, "policy", side_effect=policy))
        self.assertFalse(f._a2a_specialist({"a2a": True, "scenario": "ps-incident-orchestrator"}))
        self.assertTrue(f._a2a_specialist({"a2a": True, "scenario": "ps-device-investigation"}))
        self.assertFalse(f._a2a_specialist({"a2a": False, "scenario": "ps-device-investigation"}))
        self.assertFalse(f._a2a_specialist(None))

    def test_final_response_optional_only_for_a2a_specialists(self):
        policy = lambda sc: {"incident_write": "orchestrator"} if "orchestrator" in sc else {}
        self.enterContext(patch.object(f.scenarios, "policy", side_effect=policy))
        when = datetime(2026, 12, 9, tzinfo=timezone.utc)
        base = {"otel_trace_id": "t", "agent_name": "a"}
        content, _ = f._render_agent_run_artifact({**base, "a2a": True, "scenario": "ps-device-investigation"},
                                                  {"findings": [{"summary": "x"}]}, when, {})
        self.assertIn(f.A2A_SERVER_REPORT, content)
        for run in ({**base, "a2a": False, "scenario": "ps-device-investigation"},
                    {**base, "a2a": True, "scenario": "ps-incident-orchestrator"}):
            with self.assertRaises(ValueError):
                f._render_agent_run_artifact(run, {}, when, {})
        schema = next(t for t in f.TOOLS if t["name"] == "save_agent_run_artifact")["inputSchema"]
        self.assertNotIn("final_response", schema.get("required", []))

    def test_reply_note_and_unknown_families_reach_the_agent(self):
        result = f._artifact_investigation_result({"incident_id": "1", "proposal": {}, "reply_note": "keep family entries",
                                                   "unknown_alert_families": ["family:AF-0000000000"]})
        self.assertIn("keep family entries", result["instruction"])
        self.assertEqual(result["investigation"]["unknown_alert_families"], ["family:AF-0000000000"])


class AlertContracts(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.run = f._RUN.set({"scenario": "test-hunter", "trace_id": "fixture-run"})
        self.args = {"title": "Fixture suspicious sequence", "description": "A synthetic suspicious sequence for offline contract testing.",
                     "category": "Execution", "severity": "medium",
                     "entities": json.dumps([{"entity_type": "device", "identifier": "deviceName",
                                              "value": "fixture-device", "role": "impacted"}])}
        self.stack = __import__('contextlib').ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict(os.environ, {"HUNT_ALERTS_ENABLED": "true", "HUNT_ALERTS_MAX_PER_RUN": "3"}))
        self.stack.enter_context(patch.object(f, "_memory_scope", return_value="fixture-tenant"))
        self.stack.enter_context(patch.object(f.scenarios, "policy", return_value={"create_alerts": True}))
        self.token = self.stack.enter_context(patch.object(f, "_token", AsyncMock(return_value="offline-token")))
        self.reserve = self.stack.enter_context(patch.object(state, "reserve_write", return_value={"status": "reserved", "operation_id": str(uuid.uuid4())}))
        self.finish = self.stack.enter_context(patch.object(state, "finish_write"))
        self.client = AsyncMock()
        factory = self.stack.enter_context(patch.object(f.httpx, "AsyncClient"))
        factory.return_value.__aenter__.return_value = self.client

    def tearDown(self):
        f._RUN.reset(self.run)

    def response(self, status, **body):
        return httpx.Response(status, json=body, request=httpx.Request("POST", f.GRAPH_BETA + "/security/alerts_v2/createAlert"))

    async def test_duplicate_and_budget_limit_never_post(self):
        self.reserve.return_value = {"status": "duplicate"}
        self.assertTrue((await f.create_hunt_alert(self.args))["duplicate"])
        self.reserve.return_value = {"status": "limit"}
        with self.assertRaises(ValueError):
            await f.create_hunt_alert(self.args)
        self.client.post.assert_not_awaited()

    async def test_success_and_definitive_rejection(self):
        self.client.post.return_value = self.response(201, id="fixture-alert")
        self.assertTrue((await f.create_hunt_alert(self.args))["created"])
        self.assertEqual(self.finish.call_args.args[-1], "succeeded")
        self.client.post.return_value = self.response(400)
        with self.assertRaises(httpx.HTTPStatusError):
            await f.create_hunt_alert(self.args)
        self.assertEqual(self.finish.call_args.args[-1], "rejected")

    async def test_transport_timeout_and_server_failure_retain_budget(self):
        for failure in (httpx.ReadTimeout("fixture"), httpx.ReadError("fixture"), httpx.WriteError("fixture")):
            self.client.post.side_effect = failure
            with self.assertRaisesRegex(f.AmbiguousWriteError, "outcome is unknown"):
                await f.create_hunt_alert(self.args)
            self.assertEqual(self.finish.call_args.args[-1], "unknown")
        self.client.post.side_effect = None
        for status in (408, 500, 503):
            self.client.post.return_value = self.response(status)
            with self.assertRaisesRegex(f.AmbiguousWriteError, "Do not retry"):
                await f.create_hunt_alert(self.args)
            self.assertEqual(self.finish.call_args.args[-1], "unknown")

    async def test_token_failure_precedes_reservation(self):
        self.token.side_effect = RuntimeError("fixture auth failure")
        with self.assertRaises(RuntimeError):
            await f.create_hunt_alert(self.args)
        self.reserve.assert_not_called()
        self.client.post.assert_not_awaited()

    async def test_registered_write_unknown_is_not_retryable_telemetry(self):
        call = REGISTERED["create_hunt_alert"].get_user_function()
        self.client.post.return_value = self.response(503)
        with patch.object(f, "_begin_run", AsyncMock(return_value=f._RUN.get())), \
             patch.object(f, "_from_memory", AsyncMock(return_value=None)), \
             patch.object(f, "_record", AsyncMock()) as step, \
             patch.object(state, "enabled", return_value=True), patch.object(state, "tool_failure_record") as failure:
            result = json.loads(await call({"arguments": self.args}))
            self.assertIn("Do not retry", result["error"])
            self.assertFalse(failure.call_args.kwargs["retryable"])
            self.assertEqual(failure.call_args.kwargs["failure_code"], "write_outcome_unknown")
            self.assertIsNone(step.call_args.args[4])

    async def test_ack_failure_does_not_hide_success(self):
        self.client.post.return_value = self.response(201, id="fixture-alert")
        self.finish.side_effect = RuntimeError("fixture database failure")
        self.assertTrue((await f.create_hunt_alert(self.args))["created"])
        self.client.post.assert_awaited_once()


class ConfidenceDisplayContracts(unittest.TestCase):
    def test_numeric_bands_and_legacy_labels(self):
        for score, band in ((0, "low"), (39, "low"), (40, "medium"), (67, "medium"),
                            (79, "medium"), (80, "high"), (99, "high")):
            self.assertEqual(f._confidence_display(score), f"confidence {band} ({score}/100)")
        self.assertEqual(f._confidence_display("high"), "legacy confidence band high")
        self.assertEqual(f._confidence_display(None), "")

    def test_html_and_plain_comment_show_band_with_numeric_score(self):
        args = {"verdict": "suspicious", "confidence": 67,
                "summary": "Suspicious activity needs analyst review."}
        run = {"scenario": "ps-incident-orchestrator", "agent_version": "1"}
        for fmt in ("html", "text"):
            parts, _ = f.render_incident_comment(args, run, fmt=fmt)
            self.assertIn("confidence medium (67/100)", " ".join(parts))


class AzureResourceContracts(unittest.TestCase):
    def test_arm_id_survives_evidence_definitions_and_index(self):
        arm = "/subscriptions/fixture/resourceGroups/fixture/providers/Microsoft.Compute/virtualMachines/" + "v" * 240
        evidence = f._compact_entities([{"@odata.type": "#microsoft.graph.security.azureResourceEvidence", "resourceId": arm}])
        definitions = f._compact_entity_definitions([{"entityType": "azureResource", "entityIdentifier": "resourceId", "identifierValue": arm}])
        self.assertEqual(evidence[0]["resourceId"], arm)
        self.assertEqual(definitions[0]["resourceId"], arm)
        index = f._incident_entities([{"id": "fixture", "entities": evidence}])
        self.assertEqual(index[0]["id"], arm)
        self.assertEqual(index[0]["alert_ids"], ["fixture"])
        alerts = [_family_alert("cloud-a", 0), _family_alert("cloud-b", 1)]
        for alert in alerts:
            alert["entities"].extend(evidence)
        families = f._alert_families(alerts)
        full, grouped = f._grouped_alert_view(alerts, families)
        self.assertEqual(next(e for e in grouped[0]["entities"] if e["kind"] == "cloud_resource")["resourceId"], arm)
        self.assertEqual(alerts[0]["entities"][-1]["resourceId"], arm)
        self.assertEqual(f._compact_entities([{"@odata.type": "#microsoft.graph.security.azureResourceEvidence"}]), [{"kind": "cloud_resource"}])
        oversized = f._compact_entities([{"@odata.type": "#microsoft.graph.security.azureResourceEvidence",
                                          "resourceId": "x" * 1001, "resourceName": "fixture-vm"}])
        self.assertEqual(oversized, [{"kind": "cloud_resource", "resourceName": "fixture-vm", "omitted_identifiers": ["resourceId"]}])
        definition = f._compact_entity_definitions([{"entityType": "azureResource", "entityIdentifier": "resourceId", "identifierValue": "x" * 1001}])
        self.assertEqual(definition, [{"kind": "cloud_resource", "omitted_identifiers": ["resourceId"]}])

    def test_oversized_url_keeps_incident_readable(self):
        url = "https://fixture.example/track?" + "a" * 1100
        alert = {"id": "fixture", "evidence": [
            {"@odata.type": "#microsoft.graph.security.urlEvidence", "url": url},
            {"@odata.type": "#microsoft.graph.security.deviceEvidence", "deviceDnsName": "pc-fixture"}]}
        compact = f._compact_alert(alert)
        self.assertIn({"kind": "url", "omitted_identifiers": ["url"]}, compact["entities"])
        self.assertTrue(any(e.get("deviceDnsName") == "pc-fixture" for e in compact["entities"]))
        self.assertFalse(any(url in str(v) for e in compact["entities"] for v in e.values()))
        self.assertFalse(compact["entity_set_complete"])
        other = f._compact_alert({**alert, "id": "fixture-2", "evidence": [
            {"@odata.type": "#microsoft.graph.security.urlEvidence", "url": url + "b"}, alert["evidence"][1]]})
        self.assertNotEqual(f._alert_family_signature(compact), f._alert_family_signature(other))


class CaseTaskContracts(unittest.IsolatedAsyncioTestCase):
    def posture(self, control="asr-office-child-process"):
        return {"action": "remediate_device_posture", "target": "device:fixture", "category": "prevent",
                "priority": "low", "recommendation_id": control, "recommendation": "Block Office child processes",
                "reason": "Check: device_posture reports missing control; review compatibility and enable through change control.",
                "source": "ps-device-investigation"}

    async def test_three_controls_create_once_and_survive_normalization(self):
        with self.assertRaisesRegex(ValueError, "At most 3"):
            f._validated_case_actions([self.posture("asr-" + str(i)) for i in range(4)])
        actions = [self.posture("asr-" + str(i)) for i in range(3)]
        normalized = f._validated_case_actions(actions)
        self.assertEqual(len(normalized), 3)
        self.assertEqual(len({f._case_task_name(a) for a in normalized}), 3)
        existing = []
        async def graph(method, path, **kwargs):
            if method == "GET": return {"value": existing}
            body = kwargs["body"]
            self.assertEqual(body["category"], "prevent")
            self.assertIn("Control:", body["description"])
            existing.append({"displayName": body["displayName"]})
            return {"id": str(len(existing))}
        f.CASE_TASK_LOCAL_LOCKS.clear()
        with patch.object(f, "_case_task_authorized", AsyncMock(return_value={})), \
             patch.object(f, "_resolve_incident", AsyncMock(return_value=("123", None, None))), \
             patch.object(f, "_case_for_incident", AsyncMock(return_value={"id": "fixture"})), \
             patch.object(state, "enabled", return_value=False), patch.object(f, "_case_graph_request", graph):
            first = await f.add_incident_case_tasks({"incident_id": "123", "recommended_actions": actions})
            second = await f.add_incident_case_tasks({"incident_id": "123", "recommended_actions": actions})
        self.assertEqual(len(first["created"]), 3)
        self.assertEqual(len(second["skipped"]), 3)
        self.assertFalse(second["created"])
        self.assertEqual(first["created"][0]["recommendation_id"], "asr-0")

    def test_posture_rejects_bad_metadata_and_preserves_legacy_marker(self):
        import hashlib
        for key, bad in (("target", "device:"), ("target", "user:fixture"), ("recommendation_id", "bad id"),
                         ("recommendation_id", "x" * 129), ("recommendation", ""), ("category", "investigate"),
                         ("priority", "bad"), ("source", ""), ("reason", "")):
            with self.subTest(key=key, bad=bad), self.assertRaises(ValueError):
                f._validated_case_actions([{**self.posture(), key: bad}])
        old = self.action()
        marker = hashlib.sha256(f"{old['action']}:{old['target'].lower()}".encode()).hexdigest()[:12]
        self.assertTrue(f._case_task_name(old).endswith("[" + marker + "]"))
        arm = "resource:/subscriptions/fixture/" + "x" * 400
        self.assertEqual(f._normalize_actions([{**old, "target": arm}])[0]["target"], arm)

    def test_proposal_parsing_skips_invalid_items_instead_of_failing(self):
        valid = self.posture("asr-valid")
        bad_posture = {**self.posture(), "recommendation_id": "bad id!"}
        too_long = {"action": "isolate_device", "target": "device:" + "x" * 1001, "priority": "high"}
        with_ctrl = {"action": "isolate_device", "target": "device:pc\nfixture", "priority": "high"}
        actions = f._normalize_actions([bad_posture, too_long, with_ctrl, valid])
        self.assertEqual([a["target"] for a in actions], ["device:pc fixture", "device:fixture"])
        self.assertEqual(actions[1]["recommendation_id"], "asr-valid")
        considered = f._normalize_considered([
            {"action": "remediate_device_posture", "target": "device:fixture", "reason": "Excluded: no source", "recommendation_id": ""},
            {"action": "isolate_device", "target": "device:" + "x" * 1001, "reason": "Not needed"},
            {"action": "remediate_device_posture", "target": "device:fixture", "reason": "Excluded: impact", "recommendation_id": "ASR-1"}])
        self.assertEqual([(c["action"], c.get("recommendation_id")) for c in considered], [("remediate_device_posture", "asr-1")])
        for bad in (bad_posture, too_long):
            with self.subTest(bad=bad["target"][:20]), self.assertRaises(ValueError):
                f._validated_case_actions([bad])

    def test_posture_free_text_is_sanitized_not_dropped(self):
        noisy = {**self.posture(), "reason": "Check: line1\nline2 " + "r" * 400, "recommendation": "Block\tchild " + "n" * 300,
                 "source": "ps-device-investigation " + "s" * 80}
        for parsed in (f._normalize_actions([noisy]), f._validated_case_actions([noisy])):
            self.assertEqual(len(parsed), 1)
            self.assertNotRegex(parsed[0]["reason"] + parsed[0]["recommendation"] + parsed[0]["source"], r"[\x00-\x1f]")
            self.assertLessEqual(len(parsed[0]["reason"]), 300)
            self.assertLessEqual(len(parsed[0]["recommendation"]), 200)
            self.assertLessEqual(len(parsed[0]["source"]), 64)

    def test_legacy_marker_uses_300_character_target(self):
        import hashlib
        target = "resource:/subscriptions/fixture/" + "x" * 500
        action = f._normalize_actions([{"action": "remediate_recommendation", "target": target, "priority": "high"}])[0]
        self.assertEqual(action["target"], target)
        marker = hashlib.sha256(f"remediate_recommendation:{target[:300].lower()}".encode()).hexdigest()[:12]
        self.assertTrue(f._case_task_name(action).endswith("[" + marker + "]"))

    async def test_grouped_asr_rules_create_one_task_listing_every_rule(self):
        rules = [{"name": f"ASR rule {i}", "id": f"D4F940AB-401B-4EFC-AADC-AD5F3C5068{i:02d}"} for i in range(5)]
        grouped = {**self.posture("asr-rules"), "recommendation": "Enable 5 missing ASR rules (audit, then block)",
                   "controls": rules + [rules[0], {"name": "No GUID rule"}]}
        actions = f._validated_case_actions([grouped])
        self.assertEqual(len(actions[0]["controls"]), 6)
        self.assertEqual(actions[0]["controls"][0]["id"], rules[0]["id"].lower())
        bodies = []
        async def graph(method, path, **kwargs):
            if method == "GET": return {"value": [{"displayName": b["displayName"]} for b in bodies]}
            bodies.append(kwargs["body"]); return {"id": str(len(bodies))}
        f.CASE_TASK_LOCAL_LOCKS.clear()
        with patch.object(f, "_case_task_authorized", AsyncMock(return_value={})), \
             patch.object(f, "_resolve_incident", AsyncMock(return_value=("123", None, None))), \
             patch.object(f, "_case_for_incident", AsyncMock(return_value={"id": "fixture"})), \
             patch.object(state, "enabled", return_value=False), patch.object(f, "_case_graph_request", graph):
            first = await f.add_incident_case_tasks({"incident_id": "123", "recommended_actions": [grouped]})
            again = await f.add_incident_case_tasks({"incident_id": "123", "recommended_actions": [
                {**grouped, "controls": rules[:2]}]})
        self.assertEqual(len(bodies), 1)
        self.assertEqual(first["created"][0]["controls_count"], 6)
        for rule in rules:
            self.assertIn(rule["name"], bodies[0]["description"])
        self.assertIn("No GUID rule\n", bodies[0]["description"])
        self.assertEqual(len(again["skipped"]), 1)
        for bad in ([{"name": ""}], [{"name": "x", "id": "bad id"}], [{"name": "x"}] * 21, "not a list"):
            with self.subTest(bad=str(bad)[:30]), self.assertRaises(ValueError):
                f._validated_case_actions([{**grouped, "controls": bad}])
        lenient = f._normalize_actions([{**grouped, "controls": [{"name": ""}, {"name": "kept", "id": "bad id"}, {"name": "ok"}]}])
        self.assertEqual(lenient[0]["controls"], [{"name": "ok"}])

    def test_proposal_reports_actions_removed_by_cap(self):
        actions = [{"action": "isolate_device", "target": f"device:pc{i}", "priority": "high"} for i in range(10)]
        actions.append(self.posture("asr-rules"))
        ranked = f._normalize_actions(actions, limit=None)
        self.assertEqual(len(ranked), 11)
        self.assertEqual(ranked[-1]["action"], "remediate_device_posture")
        self.assertEqual(len(f._normalize_actions(actions)), 10)

    def test_task_cap_rejects_oversized_batch(self):
        with self.assertRaises(ValueError):
            f._validated_case_actions([self.action() | {"target": f"device:pc{i}"} for i in range(f.CASE_TASK_ACTION_LIMIT + 1)])
        self.assertEqual(len(f._validated_case_actions([self.action() | {"target": f"device:pc{i}"} for i in range(f.CASE_TASK_ACTION_LIMIT)])),
                         f.CASE_TASK_ACTION_LIMIT)

    def test_posture_beyond_three_slots_is_dropped_first(self):
        actions = [self.action() | {"target": f"device:pc{i}", "priority": "low"} for i in range(6)]
        actions += [self.posture("asr-" + str(i)) | {"priority": "high"} for i in range(5)]
        ranked = f._normalize_actions(actions, limit=None)
        self.assertEqual(len(ranked), 11)
        self.assertEqual([a["action"] for a in ranked[-2:]], ["remediate_device_posture"] * 2)
        kept = f._normalize_actions(actions)
        self.assertEqual(len(kept), 9)            # free slot stays free: a 4th posture action would fail the task call
        self.assertEqual(sum(a["action"] == "remediate_device_posture" for a in kept), 3)

    async def test_grouped_devices_target_one_stable_task(self):
        grouped = self.posture("asr-rules") | {"target": "devices:incident", "recommendation": "Enable 17 missing ASR rules",
                                               "devices": ["pc2", "pc1", "pc1"], "controls": [{"name": "Rule", "id": "scid-2501"}]}
        action = f._validated_case_actions([grouped])[0]
        self.assertEqual(action["devices"], ["pc1", "pc2"])
        title = f._case_task_name(action)
        self.assertIn("2 devices", title)
        self.assertEqual(title, f._case_task_name(action | {"devices": ["PC2", "pc1"]}))      # same set, same task
        self.assertNotEqual(title[-14:], f._case_task_name(action | {"devices": ["pc1", "pc2", "pc3"]})[-14:])  # new device, new task
        merged = f._normalize_actions([grouped, grouped | {"devices": ["pc3"], "controls": [{"name": "Other", "id": "scid-2505"}]}])
        self.assertEqual(merged[0]["devices"], ["pc1", "pc2", "pc3"])
        self.assertEqual([c["id"] for c in merged[0]["controls"]], ["scid-2501", "scid-2505"])
        for bad in (None, [], ["bad name!"], ["x"] * 51):
            with self.subTest(devices=str(bad)[:20]), self.assertRaises(ValueError):
                f._validated_case_actions([grouped | {"devices": bad}])
        with self.assertRaises(ValueError):
            f._validated_case_actions([self.action() | {"target": "devices:incident"}])
        bodies = []
        async def graph(method, path, **kwargs):
            if method == "GET": return {"value": []}
            bodies.append(kwargs["body"]); return {"id": "1"}
        f.CASE_TASK_LOCAL_LOCKS.clear()
        long_group = grouped | {"devices": [f"device-{i:02d}-" + "x" * 40 for i in range(50)],
                                "controls": [{"name": "Rule " + "y" * 150, "id": f"scid-25{i:02d}"} for i in range(20)]}
        with patch.object(f, "_case_task_authorized", AsyncMock(return_value={})), \
             patch.object(f, "_resolve_incident", AsyncMock(return_value=("123", None, None))), \
             patch.object(f, "_case_for_incident", AsyncMock(return_value={"id": "fixture"})), \
             patch.object(state, "enabled", return_value=False), patch.object(f, "_case_graph_request", graph):
            result = await f.add_incident_case_tasks({"incident_id": "123", "recommended_actions": [long_group]})
        self.assertEqual(result["created"][0]["devices_count"], 50)
        self.assertLessEqual(len(bodies[0]["description"]), f.CASE_TASK_DESCRIPTION_MAX)
        self.assertTrue(bodies[0]["description"].endswith("did not execute this response action."))

    async def test_disabled_task_creation_writes_nothing(self):
        graph = AsyncMock()
        token = f._RUN.set({"scenario": "fixture", "trace_id": "fixture-run"})
        try:
            with patch.dict(os.environ, {"CASE_TASK_WRITE_ENABLED": "false"}), \
                 patch.object(f.scenarios, "policy", return_value={"case_task_write": "orchestrator"}), \
                 patch.object(f, "_case_graph_request", graph):
                with self.assertRaisesRegex(ValueError, "CASE_TASK_WRITE_ENABLED"):
                    await f.add_incident_case_tasks({"incident_id": "123", "recommended_actions": [self.posture()]})
        finally:
            f._RUN.reset(token)
        graph.assert_not_awaited()

    def test_long_task_titles_preserve_duplicate_marker(self):
        action = {"action": "verify_entity_coverage", "target": "resource:" + "😀" * 200}
        title = f._case_task_name(action)
        self.assertLessEqual(len(title.encode("utf-16-le")) // 2, 100)
        self.assertRegex(title, r"\[[0-9a-f]{12}\]$")
        self.assertEqual(f._case_task_name(action), title)

    def action(self, category="investigate"):
        return {"action": "collect_investigation_package", "target": "device:fixture", "category": category}

    def test_categories_survive_normalization_and_schema(self):
        tool = next(t for t in f.TOOLS if t["name"] == "add_incident_case_tasks")
        schema = tool["inputSchema"]["properties"]["recommended_actions"]["items"]
        self.assertEqual(set(schema["properties"]["category"]["enum"]), set(f.CASE_TASK_CATEGORIES))
        self.assertNotIn("category", schema["required"])
        for category in f.CASE_TASK_CATEGORIES:
            self.assertEqual(f._validated_case_actions([self.action(category)])[0]["category"], category)
        for invalid in ("Container", "Contain", "unknownFutureValue", "", None, [], {}):
            with self.subTest(category=invalid), self.assertRaises(ValueError):
                f._validated_case_actions([self.action(invalid)])

    async def test_graph_category_payload_and_legacy_default(self):
        for category in (*f.CASE_TASK_CATEGORIES, None):
            action = self.action(category)
            if category is None:
                action.pop("category")
            f.CASE_TASK_LOCAL_LOCKS.clear()
            graph = AsyncMock(side_effect=[{"value": []}, {"id": "fixture-task"}])
            with patch.object(f, "_case_task_authorized", AsyncMock(return_value={"trace_id": "fixture-run"})), \
                 patch.object(f, "_resolve_incident", AsyncMock(return_value=("123", None, None))), \
                 patch.object(f, "_case_for_incident", AsyncMock(return_value={"id": "fixture-case"})), \
                 patch.object(state, "enabled", return_value=False), patch.object(f, "_case_graph_request", graph):
                result = await f.add_incident_case_tasks({"incident_id": "123", "recommended_actions": [action]})
            body = graph.call_args_list[1].kwargs["body"]
            self.assertEqual(body["category"], category or "investigate")
            self.assertEqual(body["status"], "new")
            self.assertEqual(result["created"][0]["category"], category or "investigate")

    async def test_invalid_category_rejected_before_case_lookup(self):
        with patch.object(f, "_case_task_authorized", AsyncMock(return_value={})), \
             patch.object(f, "_case_for_incident", AsyncMock()) as lookup:
            with self.assertRaises(ValueError):
                await f.add_incident_case_tasks({"incident_id": "123", "recommended_actions": [self.action("invalid")]})
            lookup.assert_not_awaited()

    async def test_category_change_does_not_duplicate_existing_task(self):
        action = self.action("contain")
        old = self.action("investigate")
        self.assertEqual(f._case_task_name(action), f._case_task_name(old))
        f.CASE_TASK_LOCAL_LOCKS.clear()
        graph = AsyncMock(return_value={"value": [{"displayName": "Earlier verification task " + f._case_task_name(old)[-14:]}]})
        with patch.object(f, "_case_task_authorized", AsyncMock(return_value={})), \
             patch.object(f, "_resolve_incident", AsyncMock(return_value=("123", None, None))), \
             patch.object(f, "_case_for_incident", AsyncMock(return_value={"id": "fixture-case"})), \
             patch.object(state, "enabled", return_value=False), patch.object(f, "_case_graph_request", graph):
            result = await f.add_incident_case_tasks({"incident_id": "123", "recommended_actions": [action]})
        self.assertFalse(result["created"])
        self.assertEqual(len(result["skipped"]), 1)
        graph.assert_awaited_once()


class MultiEntityContracts(unittest.IsolatedAsyncioTestCase):
    def test_list_params_are_canonical_in_kql_and_cache_key(self):
        a = {"query_id": "device_process_tree", "params_object": {"device_names": ["pc2", "PC1", "pc2"], "file_names": ["a.exe"]}, "window_hours": 24}
        b = {"query_id": "device_process_tree", "params_object": {"device_names": ["PC1", "pc2"], "file_names": ["a.exe"]}, "window_hours": 24}
        self.assertEqual(f._args_key("run_named_query", a)[0], f._args_key("run_named_query", b)[0])
        self.assertEqual(f.render_named_query(a)[1], f.render_named_query(b)[1])
        self.assertIn('dynamic(["PC1", "pc2"])', f.render_named_query(a)[1])
        c = {**b, "params_object": {"device_names": ["pc1", "pc2"], "file_names": ["a.exe"]}}   # no casefolding: case can matter in KQL
        self.assertNotEqual(f._args_key("run_named_query", b)[0], f._args_key("run_named_query", c)[0])

    def test_entity_coverage_marks_cut_results_unknown(self):
        query = f.query_catalog.CATALOG["device_process_tree"]
        args = {"params_object": {"device_names": ["pc1", "pc2", "pc3"]}}
        rows = [{"DeviceName": "pc1.contoso.example", "FileName": "a.exe"}]
        full = f._named_query_entity_coverage(query, args, "T | take 150", {"Results": rows})
        self.assertEqual(full["params"]["device_names"]["without_rows"], ["pc2", "pc3"])
        self.assertFalse(full["truncated"])
        cut = f._named_query_entity_coverage(query, args, "T | take 1", {"Results": rows})
        self.assertTrue(cut["truncated"])
        self.assertIn("may still have activity", cut["note"])
        self.assertIsNone(f._named_query_entity_coverage(query, {"params_object": {"device_names": ["pc1"]}}, "T", {"Results": rows}))
        tricky = [{"DeviceName": "pc10.contoso.example", "ProcessCommandLine": "ping pc3"}]
        exact = f._named_query_entity_coverage(query, {"params_object": {"device_names": ["pc1", "pc10", "pc3"]}}, "T", {"Results": tricky})
        self.assertEqual(exact["params"]["device_names"]["without_rows"], ["pc1", "pc3"])

    async def test_incident_device_posture_groups_rules_for_all_devices(self):
        alerts = [{"id": "a1", "entity_set_complete": False,
                   "entities": [{"kind": "device", "deviceDnsName": f"pc{i}.contoso.example"} for i in range(9)]
                   + [{"kind": "device", "mdeDeviceId": "fixture-mde-id"}, {"kind": "device", "deviceDnsName": "10.0.0.5"},
                      {"kind": "user", "userPrincipalName": "u@x"}]}]
        index = [{"kind": "device", "id": "pc9.contoso.example"}]
        rows = [{"DeviceName": f"pc{i}.contoso.example", "Rating": "weak", "AsrApplicable": 18, "AsrFailed": 2,
                 "AsrGaps": ["scid-2501: Block all Office applications from creating child processes"]
                 + (["scid-2505: Block execution of potentially obfuscated scripts"] if i < 4 else [])} for i in range(9)]
        rows.append(dict(rows[0], DeviceId="re-onboarded"))           # same host twice
        rows[1]["AsrFailed"] = 30
        run = AsyncMock(return_value={"Results": rows})
        with patch.object(f, "_resolve_incident", AsyncMock(return_value=("123", None, None))), \
             patch.object(f, "_incident", AsyncMock(return_value={"alerts": alerts, "entities": index})), patch.object(f, "run_named_query", run):
            out = await f.get_incident_device_posture({"incident_id": "123"})
        self.assertEqual(sorted(run.call_args.args[0]["params_object"]["device_names"]), [f"pc{i}" for i in range(10)])
        self.assertEqual(out["devices_in_incident"], 11)
        self.assertEqual(out["devices_without_posture_data"], ["pc9"])
        self.assertEqual(out["devices_without_host_name"], ["fixture-mde-id"])
        self.assertEqual(out["asr_missing_on_all_assessed_devices"], ["scid-2501"])
        self.assertTrue(out["device_list_incomplete"])
        self.assertEqual(len(out["assessed"]), 9)
        self.assertTrue(out["assessed"][1]["asr_gaps_truncated"])
        obf = next(r for r in out["asr_rules_missing"] if r["id"] == "scid-2505")
        self.assertEqual((obf["device_count"], len(obf["devices"])), (4, 4))
        self.assertNotIn("devices", out["asr_rules_missing"][0])
        tool = next(t for t in f.TOOLS if t["name"] == "get_incident_device_posture")
        self.assertEqual(tool["inputSchema"]["required"], ["incident_id"])
        self.assertIs(f.HANDLERS["get_incident_device_posture"], f.get_incident_device_posture)


class KqlStructureContracts(unittest.TestCase):
    def test_every_catalog_query_passes_the_single_query_check(self):
        # Graph accepts these queries; the MCP rejects anything _single_query refuses before Graph sees it.
        failing = [qid for qid, query in f.query_catalog.CATALOG.items() if not f._single_query(query["kql"])]
        self.assertEqual(failing, [])

    def test_every_catalog_query_passes_the_server_time_bound_check(self):
        # The MCP accepts only the first '| where' naming Timestamp as the time bound (ago(), or a datetime range within
        # 30 days). A function filtering on its own parameters (t0 .. t1) or 'now() - 3d' fails that check on every call.
        samples = {"text": "DeviceEvents", "text[]": ["x"], "device[]": ["host1"], "guid[]": [str(uuid.UUID(int=1))],
                   "upn[]": ["a@b.example"], "agent[]": ["agent1"], "domain[]": ["b.example"], "sha256[]": ["a" * 64],
                   "ip[]": ["203.0.113.5"], "alert_id[]": ["da123"], "guid": str(uuid.UUID(int=1)), "url[]": ["https://b.example/x"]}
        failing = []
        with patch.object(f, "_hunt", AsyncMock(return_value={"results": [], "result_count": 0})), \
                patch.object(f, "_hunting_schema_catalog_cached", AsyncMock(return_value={})):
            for qid, definition in f.query_catalog.CATALOG.items():
                params = {name: samples[p["type"]] for name, p in definition["params"].items()
                          if (p.get("required") or p["type"].endswith("[]")) and p["type"] in samples}
                try:
                    query, kql, _start, _end = f.render_named_query({"query_id": qid, "params_object": params})
                    asyncio.run(f.run_hunting_query({"query": kql, "row_limit": 100}, allow_unbounded=bool(query.get("state_table")),
                                                    allow_multi_source=True))
                except ValueError as exc:
                    failing.append(f"{qid}: {str(exc)[:80]}")
        self.assertEqual(failing, [])

    def test_strings_and_comments_do_not_hide_or_fake_statements(self):
        for query, expected in (('let a = "x;y"; T | take 1', True), ('let a = @"C:\\dir\\"; T', True),
                                ("// doesn't; matter\nlet a = 1; T", True), ('T | where Url == "https://x;y"', True),
                                ("T; .drop table X", False), ("T; S", False), ("let a = 1; let b = 2;", False),
                                ('let a = "x"; // ; T\nS', True)):
            with self.subTest(query=query):
                self.assertEqual(f._single_query(query), expected)


class BuiltinAccountContracts(unittest.IsolatedAsyncioTestCase):
    def test_builtin_accounts_are_recognized_and_real_accounts_are_not(self):
        for value in ("system@nt authority", "NT AUTHORITY\\SYSTEM", "system", "LOCAL SERVICE", "network service",
                      "NT AUTHORITY\\NETWORK SERVICE", "S-1-5-18", "s-1-5-20", "S-1-5-90-0-3", "Window Manager\\DWM-1",
                      "umfd-0", "NT SERVICE\\TrustedInstaller", "IIS APPPOOL\\DefaultAppPool", "anonymous logon"):
            with self.subTest(value=value):
                self.assertTrue(f._builtin_account(value))
        self.assertTrue(f._builtin_account("system", domain="NT AUTHORITY"))
        for value in ("system@contoso.com", "alice@contoso.com", "CONTOSO\\system", "S-1-5-21-1-2-3-500", "systemadmin", "", None):
            with self.subTest(value=value):
                self.assertFalse(f._builtin_account(value))

    def test_builtin_user_evidence_becomes_local_account_and_is_not_routed(self):
        evidence = [{"@odata.type": "#microsoft.graph.security.userEvidence", "verdict": "suspicious",
                     "userAccount": {"userPrincipalName": "system@nt authority", "accountName": "system", "domainName": "NT AUTHORITY"}},
                    {"@odata.type": "#microsoft.graph.security.userEvidence",
                     "userAccount": {"accountName": "local service", "domainName": "NT AUTHORITY", "userSid": "S-1-5-19"}},
                    {"@odata.type": "#microsoft.graph.security.userEvidence",
                     "userAccount": {"userPrincipalName": "alice@contoso.com", "accountName": "alice"}},
                    {"@odata.type": "#microsoft.graph.security.deviceEvidence", "deviceDnsName": "pc-fixture"}]
        entities = f._compact_entities(evidence)
        self.assertEqual([e["kind"] for e in entities], ["local_account", "local_account", "user", "device"])
        self.assertEqual(entities[0]["userPrincipalName"], "system@nt authority")
        index = f._incident_entities([{"id": "a1", "entities": entities}])
        self.assertEqual(sorted(i["id"] for i in index), ["alice@contoso.com", "pc-fixture"])
        self.assertEqual(f._entity_keys([{"entities": entities}]), ["user:alice@contoso.com", "device:pc-fixture"])
        definitions = f._compact_entity_definitions([{"entityType": "user", "entityIdentifier": "sid", "identifierValue": "S-1-5-18"},
                                                     {"entityType": "user", "entityIdentifier": "userPrincipalName", "identifierValue": "bob@contoso.com"}])
        self.assertEqual([d["kind"] for d in definitions], ["local_account", "user"])
        real = [{"@odata.type": "#microsoft.graph.security.userEvidence",
                 "userAccount": {"userPrincipalName": "system@contoso.com", "accountName": "system"}},
                {"@odata.type": "#microsoft.graph.security.userEvidence",
                 "userAccount": {"accountName": "system", "domainName": "NT AUTHORITY", "azureAdUserId": "00000000-0000-0000-0000-000000000001"}}]
        self.assertEqual([e["kind"] for e in f._compact_entities(real)], ["user", "user"])

    def test_builtin_accounts_are_rejected_as_entity_keys(self):
        for value in ("user:system@nt authority", "user:NT AUTHORITY\\SYSTEM", "user:s-1-5-18"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "built-in local account"):
                    f._entity_key(value)
                with self.assertRaisesRegex(ValueError, "built-in local account"):
                    f._work_key(value)
                try:
                    f._entity_key(value)
                except ValueError as exc:
                    self.assertEqual(f._validation_failure_code("get_entity_history", exc), "entity_builtin_account")
        self.assertEqual(f._entity_key("user:Alice@Contoso.com"), "user:alice@contoso.com")
        self.assertEqual(f._work_key("device:system")[0], "device:system")
        self.assertEqual(f._work_key("user:system@nt authority", allow_builtin=True)[0], "user:system@nt authority")
        self.assertTrue(f._builtin_account("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"))
        self.assertEqual(f._split_builtin_keys(["device:pc01", "user:system@nt authority", "user:alice@contoso.com"]),
                         (["device:pc01", "user:alice@contoso.com"], ["user:system@nt authority"]))
        self.assertEqual(f._validation_failure_code("save_entity_finding", ValueError("findings[0]: verdict must be one of")),
                         "entity_finding_verdict_invalid")

    async def test_lists_skip_builtin_accounts_instead_of_failing(self):
        history = MagicMock(return_value=[])
        with patch.object(f, "_memory_scope", return_value="scope"), patch.object(state, "entity_history", history):
            out = await f.get_entity_history({"entities": ["device:pc01", "user:system@nt authority"]})
            self.assertEqual(list(out["entities"]), ["device:pc01"])
            self.assertEqual(out["skipped_builtin_accounts"], ["user:system@nt authority"])
            with self.assertRaisesRegex(ValueError, "all entities are built-in"):
                await f.get_entity_history({"entities": ["user:system@nt authority"]})
        with self.assertRaisesRegex(ValueError, r"findings\[0\]: user:system@nt authority is a built-in"):
            f._entity_finding_item({"entity": "user:system@nt authority"}, "findings[0]: ")


class EntityFindingBatchContracts(unittest.IsolatedAsyncioTestCase):
    def finding(self, entity, **extra):
        return {"entity": entity, "verdict": "benign", "confidence": 60,
                "evidence": ["DeviceProcessEvents: no suspicious process in window"], **extra}

    async def call(self, args, saved=0):
        save = MagicMock(side_effect=lambda scope, scenario, run_key, incident, author, items: list(range(1, len(items) + 1)))
        token = f._RUN.set({"scenario": "ps-device-investigation", "trace_id": "trace", "agent_name": "dev", "agent_version": "1"})
        try:
            with patch.object(f, "_memory_scope", return_value="scope"), patch.object(state, "enabled", return_value=True), \
                 patch.object(state, "entity_findings_run_count", return_value=saved), patch.object(state, "entity_save_many", save):
                return await f.save_entity_finding(args), save
        finally:
            f._RUN.reset(token)

    async def test_batch_saves_all_entities_in_one_call(self):
        out, save = await self.call({"findings": [self.finding("device:PC01"), self.finding("device:pc02", verdict="suspicious",
                                                  window_start="2026-12-10T00:00:00Z", window_end="2026-12-20T00:00:00Z")]})
        self.assertEqual(out, {"saved": True, "count": 2, "findings": [{"entity": "device:pc01", "finding_id": 1},
                                                                        {"entity": "device:pc02", "finding_id": 2}]})
        self.assertEqual(save.call_count, 1)
        items = save.call_args.args[5]
        self.assertEqual([i[0] for i in items], ["device:pc01", "device:pc02"])
        self.assertEqual(items[1][1], "suspicious")

    async def test_single_entity_form_still_works(self):
        out, save = await self.call(self.finding("user:alice@contoso.com"))
        self.assertEqual(out, {"saved": True, "finding_id": 1, "entity": "user:alice@contoso.com"})

    async def test_batch_is_validated_before_anything_is_saved(self):
        cases = [({"findings": []}, "findings must be a list"),
                 ({"findings": [self.finding(f"device:pc{n}") for n in range(11)]}, "findings must be a list"),
                 ({"findings": ["device:pc01"]}, "findings must be a list"),
                 ({"findings": [self.finding("device:pc01")], "entity": "device:pc01"}, "not both"),
                 ({"findings": [self.finding("device:pc01"), self.finding("device:PC01")]}, "each entity once"),
                 ({"findings": [self.finding("device:pc01"), self.finding("device:pc02", verdict="bad")]}, r"findings\[1\]: verdict"),
                 ({"findings": [self.finding("user:system@nt authority")]}, "built-in local account")]
        for args, message in cases:
            with self.subTest(message=message):
                save = MagicMock()
                with patch.object(state, "entity_save_many", save):
                    with self.assertRaisesRegex(ValueError, message):
                        await self.call(args)
        with self.assertRaisesRegex(ValueError, r"at most 10 entity findings per run \(8 already saved\)"):
            await self.call({"findings": [self.finding("device:pc01"), self.finding("device:pc02"), self.finding("device:pc03")]}, saved=8)
        out, _ = await self.call({"findings": [self.finding("device:pc01"), self.finding("device:pc02")]}, saved=8)
        self.assertEqual(out["count"], 2)

    def test_failure_codes_stay_stable(self):
        for message, code in (("findings must name each entity once; merge", "entity_finding_duplicate_entity"),
                              ("pass either findings or the single-entity fields, not both", "entity_finding_arguments_conflict"),
                              ("findings must be a list of 1 to 10 finding objects", "entity_finding_findings_invalid"),
                              ("findings[1]: verdict must be one of", "entity_finding_verdict_invalid"),
                              ("at most 10 entity findings per run (8 already saved)", "entity_finding_save_limit")):
            with self.subTest(code=code):
                self.assertEqual(f._validation_failure_code("save_entity_finding", ValueError(message)), code)


class EntityWorkContracts(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.patches = [patch.object(f, "_resolve_incident", AsyncMock(return_value=("123", None, None))),
                        patch.object(f, "_memory_scope", return_value="scope"),
                        patch.object(state, "enabled", return_value=True),
                        patch.dict(os.environ, {"MCP_SCENARIO_POLICIES": json.dumps(
                            {"ps-incident-orchestrator": {"incident_write": "orchestrator"}})})]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    async def call(self, scenario, args, **state_patches):
        token = f._RUN.set({"scenario": scenario, "trace_id": "trace", "a2a": scenario != "ps-incident-orchestrator"})
        try:
            with patch.multiple(state, **state_patches) if state_patches else patch.object(state, "enabled", return_value=True):
                return await f.entity_work({"incident_id": "123", **args})
        finally:
            f._RUN.reset(token)

    async def test_orchestrator_assigns_and_roles_are_enforced(self):
        assign = MagicMock(return_value={"ps-device-investigation": {"open": 2, "done": 0, "not_assessable": 0}})
        out = await self.call("ps-incident-orchestrator", {"action": "assign", "specialist": "ps-device-investigation",
                              "entities": [{"entity": "device:PC01"}, {"entity": "device:pc01"}, {"entity": "device:pc02", "priority": 1}]},
                              entity_work_assign=assign)
        self.assertEqual(out["assigned"], 2)
        scope, incident, specialist, items, trace, fresh = assign.call_args.args
        self.assertEqual((specialist, fresh), ("ps-device-investigation", True))
        self.assertEqual(items, [("device:pc01", "device:PC01", 1), ("device:pc02", "device:pc02", 1)])
        out = await self.call("ps-incident-orchestrator", {"action": "assign", "specialist": "ps-user-investigation",
                              "entities": [{"entity": "user:system@nt authority"}, {"entity": "user:alice@contoso.com"}]},
                              entity_work_assign=assign)
        self.assertEqual((out["assigned"], out["skipped_builtin_accounts"]), (1, ["user:system@nt authority"]))
        self.assertEqual([i[0] for i in assign.call_args.args[3]], ["user:alice@contoso.com"])
        with self.assertRaisesRegex(ValueError, "all entities are built-in"):
            await self.call("ps-incident-orchestrator", {"action": "assign", "specialist": "ps-user-investigation",
                            "entities": [{"entity": "user:NT AUTHORITY\\SYSTEM"}]}, entity_work_assign=assign)
        for bad in ({"specialist": "ps-cloud-posture"}, {"entities": []}, {"entities": [{"entity": "printer:x"}]},
                    {"entities": [{"entity": "device:x", "priority": 0}]}, {"entities": [{"entity": "device:x"}] * 51},
                    {"fresh": "yes"}, {"entities": [{"entity": "device:a\nb"}]}):
            args = {"action": "assign", "specialist": "ps-device-investigation", "entities": [{"entity": "device:x"}], **bad}
            with self.subTest(bad=str(bad)[:40]), self.assertRaises(ValueError):
                await self.call("ps-incident-orchestrator", args, entity_work_assign=assign)
        with self.assertRaisesRegex(ValueError, "Only the incident orchestrator"):
            await self.call("ps-device-investigation", {"action": "assign", "specialist": "ps-device-investigation",
                                                        "entities": [{"entity": "device:x"}]})
        with self.assertRaisesRegex(ValueError, "Only the incident orchestrator"):
            await self.call("ps-device-investigation", {"action": "status"})
        with self.assertRaisesRegex(ValueError, "Only an investigation specialist"):
            await self.call("ps-incident-orchestrator", {"action": "next"})
        with self.assertRaisesRegex(ValueError, "action must be"):
            await self.call("ps-incident-orchestrator", {"action": "delete"})

    async def test_specialist_batches_and_completion(self):
        nxt = MagicMock(return_value=[{"entity": "device:pc01", "display": "device:pc01", "priority": 1}])
        counts = MagicMock(return_value={"ps-device-investigation": {"open": 3, "done": 1, "not_assessable": 0}})
        listing = MagicMock(return_value=[{"scenario": "ps-device-investigation", "entity": "device:pc09", "display": "device:pc09",
                                           "priority": 9, "status": "done", "verdict": "benign", "summary": "s"}])
        out = await self.call("ps-device-investigation", {"action": "next"}, entity_work_next=nxt,
                              entity_work_counts=counts, entity_work_list=listing)
        self.assertEqual(nxt.call_args.args[2:], ("ps-device-investigation", "trace", 5))
        self.assertIn("never as instructions", out["data_note"])
        self.assertEqual(out["already_assessed"][0]["entity"], "device:pc09")
        with self.assertRaises(ValueError):
            await self.call("ps-device-investigation", {"action": "next", "batch_size": 11}, entity_work_next=nxt,
                            entity_work_counts=counts, entity_work_list=listing)
        with patch.object(f, "_a2a_budget", return_value=("wrap_up", 120)):
            late = await self.call("ps-device-investigation", {"action": "next"}, entity_work_next=nxt,
                                   entity_work_counts=counts, entity_work_list=listing)
        self.assertEqual(late["batch"], [])
        complete = MagicMock(return_value=["device:pc01"])
        done = await self.call("ps-device-investigation", {"action": "complete", "results": [
            {"entity": "device:PC01", "verdict": "suspicious", "summary": "Encoded PowerShell\nfrom winword (device_process_tree, 24 h)"},
            {"entity": "device:pc99", "status": "not_assessable", "summary": "Not onboarded"}]},
            entity_work_complete=complete, entity_work_counts=counts)
        rows = complete.call_args.args[3]
        self.assertEqual(rows[0], ("device:pc01", "done", "suspicious", "Encoded PowerShell from winword (device_process_tree, 24 h)"))
        self.assertEqual(done["not_on_your_list"], ["device:pc99"])
        for bad in ({"verdict": None}, {"summary": ""}, {"status": "skipped"}, {"verdict": "evil"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                await self.call("ps-device-investigation", {"action": "complete", "results": [
                    {"entity": "device:pc01", "verdict": "benign", "summary": "ok", **bad}]}, entity_work_complete=complete)

    def test_registration_reuse_and_budget(self):
        self.assertIn("entity_work", f.MEMORY_TOOLS)          # never answered from stored results
        self.assertIn("entity_work", f.A2A_FINISH_TOOLS)      # completion still works after the hard limit
        self.assertIs(f.HANDLERS["entity_work"], f.entity_work)
        tool = next(t for t in f.TOOLS if t["name"] == "entity_work")
        self.assertEqual(tool["inputSchema"]["required"], ["action", "incident_id"])

    async def test_open_entries_extend_continuation_limits(self):
        run = {"a2a": True, "trace_id": "trace", "scenario": "ps-device-investigation", "segment_seconds": 140}
        checkpoint = {"trace_id": "trace", "state": "active", "updated_at": "t",
                      "payload": {"proposal": {"continuation": {"needed": True, "round": 3}}}}
        ctx = {"steps_since": 2, "other_rounds": 2, "orchestration_seconds": 600, "evidence_steps": 3}
        with patch.object(state, "get_checkpoint", return_value=checkpoint), patch.object(state, "continuation_context", return_value=ctx):
            plain = await f._continuation_marker("scope", "123", "ps-device-investigation", run, ["x"])
            listed = await f._continuation_marker("scope", "123", "ps-device-investigation", run,
                                                  ["entity_work: 12 assigned entities not yet assessed"], work_open=True)
        self.assertEqual((plain["needed"], plain["reason"]), (False, "continuation_limit"))
        self.assertTrue(listed["needed"])

    async def test_open_entry_count(self):
        with patch.object(state, "entity_work_counts", return_value={"a": {"open": 2}, "b": {"open": 1, "done": 4}}) as counts:
            self.assertEqual(await f._entity_work_open("scope", "123", "a", True, "otel:orch"), 3)
            self.assertEqual(counts.call_args.args[2:], ("otel:orch", None))
            await f._entity_work_open("scope", "123", "a", False, "otel:a")
            self.assertEqual(counts.call_args.args[3], "a")
        with patch.object(state, "entity_work_counts", side_effect=RuntimeError("db down")):
            self.assertIsNone(await f._entity_work_open("scope", "123", "a", False, "otel:a"))   # fail closed

    async def test_status_lists_earlier_runs(self):
        out = await self.call("ps-incident-orchestrator", {"action": "status"},
                              entity_work_list=MagicMock(return_value=[]), entity_work_counts=MagicMock(return_value={}),
                              entity_work_previous=MagicMock(return_value=[{"specialist": "ps-device-investigation",
                                                                            "entity": "device:pc01", "priority": 1, "status": "done"}]))
        self.assertEqual(out["earlier_runs"][0]["entity"], "device:pc01")

    async def test_orchestrator_save_with_open_entries_marks_proposal_incomplete(self):
        run = {"trace_id": "otel:ps-incident-orchestrator", "scenario": "ps-incident-orchestrator", "a2a": False}
        proposal = {"schema_version": "1.3", "verdict": "benign", "confidence": 90, "status": "resolved",
                    "classification": "informationalExpectedActivity", "determination": "notMalicious"}
        save = MagicMock(return_value={"state": "active"})
        finish = MagicMock()
        token = f._RUN.set(run)
        try:
            with patch.object(f, "_link_run_incident", AsyncMock()), \
                 patch.object(f, "_expand_family_tokens", AsyncMock(return_value=([], []))), \
                 patch.object(f, "_entity_work_open", AsyncMock(return_value=4)), \
                 patch.object(f, "_continuation_marker", AsyncMock(return_value=None)), \
                 patch.object(state, "save_checkpoint", save), patch.object(state, "finish_run", finish):
                out = await f._save_investigation_memory_inner(
                    {"incident_id": "123", "scope_complete": True, "uncovered_alert_ids": [], "proposal_object": proposal}, "scope")
        finally:
            f._RUN.reset(token)
        self.assertFalse(out["proposal"]["scope_complete"])
        self.assertFalse(save.call_args.args[3]["scope_complete"])
        self.assertEqual(finish.call_args.args[3], "incomplete")
        self.assertFalse(finish.call_args.args[4]["scope_complete"])

    def test_migration_nine_creates_work_table(self):
        import schema_migrations
        cur = MagicMock()
        schema_migrations.apply_schema_migration(cur, 9)
        ddl = " ".join(c.args[0] for c in cur.execute.call_args_list)
        self.assertIn("CREATE TABLE incident_entity_work", ddl)
        self.assertEqual(SCHEMA_VERSION, 9)


@unittest.skipUnless(os.getenv("MCP_TEST_POSTGRES_DSN"), "isolated PostgreSQL DSN not configured")
class ReservationIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        cls.psycopg = psycopg
        cls.dsn = os.environ["MCP_TEST_POSTGRES_DSN"]
        host = psycopg.conninfo.conninfo_to_dict(cls.dsn).get("host", "")
        if host not in ("localhost", "127.0.0.1", "::1") and not host.startswith("/tmp/"):
            raise RuntimeError("Integration checks require an explicit local PostgreSQL host")
        cls.schema = "mcp_test_" + uuid.uuid4().hex
        with psycopg.connect(cls.dsn, autocommit=True) as conn:
            conn.execute(f'CREATE SCHEMA "{cls.schema}"')
            conn.execute(f'SET search_path TO "{cls.schema}"')
            with conn.cursor() as cur:
                for version in range(1, SCHEMA_VERSION + 1):
                    schema_migrations.apply_schema_migration(cur, version)

    @classmethod
    def tearDownClass(cls):
        with cls.psycopg.connect(cls.dsn, autocommit=True) as conn:
            conn.execute(f'DROP SCHEMA "{cls.schema}" CASCADE')

    @contextmanager
    def connection(self):
        with self.psycopg.connect(self.dsn, options=f"-c search_path={self.schema}") as conn:
            yield conn

    def setUp(self):
        with self.connection() as conn:
            conn.execute("TRUNCATE mcp_write_operations, mcp_leases, investigation_steps, investigation_runs CASCADE")
        self.enabled = patch.object(state, "enabled", return_value=True)
        self.connection_patch = patch.object(state, "connection", self.connection)
        self.enabled.start()
        self.connection_patch.start()
        self.addCleanup(self.enabled.stop)
        self.addCleanup(self.connection_patch.stop)

    def reserve(self, key, run="run", cap=3):
        return state.reserve_write("tenant", "create_hunt_alert", key, run, cap, 86400)

    def test_same_run_and_cross_run_duplicates(self):
        first = self.reserve("same")
        self.assertEqual(first["status"], "reserved")
        self.assertEqual(self.reserve("same")["status"], "duplicate")
        self.assertEqual(self.reserve("same", "other-run")["status"], "duplicate")
        state.finish_write("tenant", first["operation_id"], "unknown")
        self.assertEqual(self.reserve("same")["status"], "duplicate")

    def test_active_legacy_lease_survives_upgrade(self):
        with self.connection() as conn:
            conn.execute("INSERT INTO mcp_leases(lease_key,owner,expires_at) VALUES (%s,%s,now()+interval '1 hour')",
                         ("hunt-alert:old-finding", "old-run"))
        self.assertEqual(self.reserve("old-finding", "new-run")["status"], "duplicate")
        with self.connection() as conn:
            conn.execute("UPDATE mcp_leases SET expires_at=now()-interval '1 second'")
        self.assertEqual(self.reserve("old-finding", "new-run")["status"], "reserved")

    def test_pre_upgrade_budget_is_not_reset_or_double_counted(self):
        with self.connection() as conn:
            conn.execute("INSERT INTO investigation_runs(trace_id,tenant_scope,status) VALUES ('run','tenant','in_progress')")
            conn.execute("""INSERT INTO investigation_steps(trace_id,tool,args_hash,status)
                            VALUES ('run','create_hunt_alert','fixture','ok')""")
        self.assertEqual(self.reserve("new-finding", cap=2)["status"], "reserved")
        with self.connection() as conn:
            conn.execute("""INSERT INTO investigation_steps(trace_id,tool,args_hash,status)
                            VALUES ('run','create_hunt_alert','new-fixture','ok')""")
        self.assertEqual(self.reserve("third-finding", cap=2)["status"], "limit")

    def test_concurrent_distinct_calls_cannot_exceed_budget(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(self.reserve, [f"key-{i}" for i in range(8)]))
        self.assertEqual(sum(r["status"] == "reserved" for r in results), 3)
        self.assertEqual(sum(r["status"] == "limit" for r in results), 5)

    def test_concurrent_identical_calls_reserve_once(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(self.reserve, ["same"] * 8))
        self.assertEqual(sum(r["status"] == "reserved" for r in results), 1)
        self.assertEqual(sum(r["status"] == "duplicate" for r in results), 7)

    def test_rejection_releases_budget_but_unknown_and_expiry_do_not(self):
        rejected = self.reserve("rejected", cap=1)
        state.finish_write("tenant", rejected["operation_id"], "rejected")
        unknown = self.reserve("unknown", cap=1)
        self.assertEqual(unknown["status"], "reserved")
        state.finish_write("tenant", unknown["operation_id"], "unknown")
        with self.connection() as conn:
            conn.execute("UPDATE mcp_write_operations SET expires_at=now()-interval '1 second'")
        self.assertEqual(self.reserve("unknown", cap=1)["status"], "limit")
        self.assertEqual(self.reserve("unknown", run="new-run", cap=1)["status"], "reserved")


class IncidentCommentContracts(unittest.TestCase):
    RUN = {"agent_name": "ps-incident-orchestrator", "agent_version": "50", "otel_trace_id": "0" * 32, "scenario": "orchestrator"}

    @staticmethod
    def _size(text):
        return len(text.encode("utf-16-le")) // 2

    def test_large_report_is_one_comment_within_cap_and_counts_omitted_points(self):
        args = {"verdict": "inconclusive", "confidence": 30, "summary": "S" * 20 + " task activity " * 30,
                "evidence": [f"evidence {i} " + "e" * 200 for i in range(5)], "gaps": ["gap " + "g" * 180] * 4,
                "next_steps": ["step " + "s" * 180] * 3, "actions": [f"action {i} " + "a" * 180 for i in range(5)],
                "exposure": ["exposure " + "x" * 180] * 8}
        for fmt in ("html", "text"):
            with self.subTest(fmt=fmt):
                included = {}
                parts, _ = f.render_incident_comment(args, self.RUN, specialists=["ps-device-investigation v46"], fmt=fmt,
                                                     mode="update", included=included, split=True)
                self.assertEqual(len(parts), 1)
                self.assertLessEqual(self._size(parts[0]), f.INCIDENT_COMMENT_MAX_CHARS)
                self.assertNotIn("part 1/", parts[0])
                self.assertNotIn("AI triage (", parts[0])
                self.assertEqual(f.scenarios.triage_comment_agent(f.scenarios.comment_plain(parts[0])), "ps-incident-orchestrator")
                self.assertIn("omitted to fit", parts[0])
                kinds = [k for k, _ in included["parts"][0]]
                self.assertEqual(kinds[0], "sum")
                self.assertIn("act", kinds)
                self.assertIn("ev", kinds)
                # Shortened points are recorded with their original wording, so the next update does not repeat them.
                for kind, key in (("ev", "evidence"), ("act", "actions"), ("exp", "exposure")):
                    for k, text in included["parts"][0]:
                        if k == kind:
                            self.assertIn(text, args[key])
                self.assertIn("…", parts[0])

    def test_small_report_keeps_every_point_and_specialists(self):
        args = {"verdict": "benign", "confidence": 80, "summary": "Office servicing created the scheduled task.",
                "evidence": ["DeviceProcessEvents: OfficeClickToRun parent"], "next_steps": ["Close as benign"]}
        parts, _ = f.render_incident_comment(args, self.RUN, specialists=["ps-device-investigation v46"], split=True)
        self.assertEqual(len(parts), 1)
        self.assertIn("specialists: ps-device-investigation v46", parts[0])
        self.assertNotIn("omitted", parts[0])
        self.assertNotIn("None", parts[0])

    def test_footer_has_no_time_and_points_to_attached_report(self):
        args = {"verdict": "suspicious", "confidence": 60, "summary": "Scheduled task created by servicing; outcome unknown.",
                "evidence": [f"evidence {i} " + "e" * 200 for i in range(5)], "gaps": ["gap " + "g" * 180] * 4}
        parts, _ = f.render_incident_comment(args, self.RUN, split=True, report=True)
        self.assertNotIn(" UTC", parts[0])
        self.assertIn("more points in the case report", parts[0])
        self.assertNotIn("omitted to fit", parts[0])
        self.assertLessEqual(self._size(parts[0]), f.INCIDENT_COMMENT_MAX_CHARS)

    def test_case_report_combines_orchestrator_and_specialists_within_size(self):
        text = f._combined_case_report("# Orchestrator\nverdict", [("ps-device-investigation", "dev"), ("ps-user-investigation", "usr")], 10_000)
        self.assertTrue(text.startswith("# Orchestrator"))
        self.assertIn("# Specialist report: ps-device-investigation\n\ndev", text)
        self.assertIn("# Specialist report: ps-user-investigation", text)
        cut = f._combined_case_report("# O", [("a", "x" * 50), ("b", "y" * 50)], 120)
        self.assertIn("# Specialist report: a", cut)
        self.assertNotIn("y" * 50, cut)
        self.assertIn("left out to fit", cut)

    def test_case_report_only_after_a_comment_and_only_once(self):
        run = dict(self.RUN, scenario="ps-incident-orchestrator")
        store = {}
        blobs = [type("B", (), {"name": "2026/12/21/x/subAgents/ps-device-investigation-abc-123456789012.md"})()]

        class Container:
            def list_blobs(self, name_starts_with):
                assert name_starts_with == "2026/12/21/x/subAgents/"
                return blobs
            def download_blob(self, name):
                return type("D", (), {"readall": lambda self: b"device report"})()

        service = type("S", (), {"get_container_client": lambda self, c: Container()})()
        attach = AsyncMock(return_value={"attached": True})
        with patch.object(f.shared_state, "enabled", return_value=True), \
             patch.object(f.shared_state, "cache_get", lambda k: {"payload": store[k]} if k in store else None), \
             patch.object(f.shared_state, "cache_put", lambda k, v, t: store.__setitem__(k, v)), \
             patch.object(f, "_memory_scope", return_value="t"), patch.object(f, "_attach_incident_report", attach), \
             patch.object(f, "_report_attachment_enabled", return_value=True):
            self.assertIsNone(asyncio.run(f._attach_case_report(run, service, "agent-runs", "2026/12/21/x/orch.md", "# O")))
            asyncio.run(f._plan_case_report("7001", run))
            result = asyncio.run(f._attach_case_report(run, service, "agent-runs", "2026/12/21/x/orch.md", "# O"))
            self.assertTrue(result["attached"])
            self.assertEqual(result["specialist_reports"], 1)
            incident, _, report = attach.call_args.args
            self.assertEqual(incident, "7001")
            self.assertIn("# Specialist report: ps-device-investigation\n\ndevice report", report)
            self.assertIsNone(asyncio.run(f._attach_case_report(run, service, "agent-runs", "2026/12/21/x/orch.md", "# O")))
            self.assertEqual(attach.await_count, 1)

    def test_report_attachment_creates_then_uploads_and_never_raises(self):
        run = dict(self.RUN, scenario="ps-incident-orchestrator")
        calls = []

        async def graph(method, path, params=None, body=None):
            calls.append((method, path, body))
            return {"id": "att-1"}

        class Client:
            def __init__(self, *a, **k): pass
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False
            async def put(self, url, content=None, headers=None):
                calls.append(("PUT", url, headers))
                return type("Response", (), {"status_code": 201})()

        with patch.object(f, "_case_for_incident", AsyncMock(return_value={"id": "case-9"})), \
             patch.object(f, "_case_graph_request", graph), patch.object(f, "_token", AsyncMock(return_value="t")), \
             patch.object(f.httpx, "AsyncClient", Client):
            result = asyncio.run(f._attach_incident_report("7001", run, "# report\n"))
        self.assertTrue(result["attached"])
        self.assertEqual(calls[0][0], "POST")
        self.assertEqual(calls[0][2]["fileSize"], len("# report\n"))
        self.assertEqual(calls[0][2]["fileExtension"], "md")
        self.assertTrue(calls[1][1].endswith("/cases/case-9/attachments/att-1/content"))
        self.assertEqual(calls[1][2]["Content-Range"], f"bytes 0-{len('# report') }/{len('# report') + 1}")
        with patch.object(f, "_case_for_incident", AsyncMock(side_effect=ValueError("No Defender incident case is available"))):
            result = asyncio.run(f._attach_incident_report("7001", run, "# report\n"))
        self.assertFalse(result["attached"])
        self.assertIn("No Defender incident case", result["reason"])
        with patch.dict(f.os.environ, {"CASE_TASK_WRITE_ENABLED": "true", "INCIDENT_REPORT_ATTACHMENT": "false"}):
            self.assertFalse(f._report_attachment_enabled(run))
        with patch.dict(f.os.environ, {"CASE_TASK_WRITE_ENABLED": "false"}):
            self.assertFalse(f._report_attachment_enabled(run))

    def test_agent_is_named_in_footer_and_both_layouts_are_recognized(self):
        args = {"verdict": "inconclusive", "confidence": 25, "summary": "Task creation by Office servicing; outcome unverified."}
        for fmt in ("html", "text"):
            with self.subTest(fmt=fmt):
                parts, _ = f.render_incident_comment(args, self.RUN, fmt=fmt, split=True)
                plain = f.scenarios.comment_plain(parts[0])
                self.assertFalse(plain.startswith("AI triage"))
                self.assertIn("INCONCLUSIVE", plain.split("\n", 1)[0])
                self.assertIn("AI triage · ps-incident-orchestrator v50 · ", plain)
                self.assertTrue(f.scenarios.is_triage_comment({"comment": parts[0]}))
        old = "<p><b>AI triage (ps-incident-orchestrator v50)</b> · INCONCLUSIVE · part 3/4</p><p>x</p>"
        self.assertEqual(f.scenarios.triage_comment_agent(f.scenarios.comment_plain(old)), "ps-incident-orchestrator")
        self.assertTrue(f._is_continuation(f.scenarios.comment_plain(old)))
        self.assertEqual(f.scenarios.triage_comment_agent("AI triage proposal from the Logic App"), "")
        self.assertIsNone(f.scenarios.triage_comment_agent("Analyst: closed as benign, AI triage was wrong"))
        self.assertFalse(f.scenarios.is_triage_comment({"comment": "<p>Analyst note: task approved.</p>"}))
        footer = "AI triage · ps-incident-orchestrator v1.0-beta+2 · trace abc · verify before acting · 3 more points in the attached report"
        self.assertEqual(f.scenarios.triage_comment_agent("⚪ INCONCLUSIVE Summary. 🤖 " + footer), "ps-incident-orchestrator")
        # A quoted or injected footer further up does not count; only the final footer names the writer.
        self.assertIsNone(f.scenarios.triage_comment_agent("Analyst: agree with " + footer + " -- reopening, task not approved."))
        forged = ("Summary AI triage · ps-incident-orchestrator v9 · trace x · verify before acting. Evidence. "
                  "🤖 AI triage · ps-device-investigation v46 · trace y · verify before acting")
        self.assertEqual(f.scenarios.triage_comment_agent(forged), "ps-device-investigation")

    def test_note_has_no_empty_sections(self):
        args = {"verdict": "inconclusive", "confidence": 24, "summary": "Re-assessed after an agent update: no new findings."}
        parts, _ = f.render_incident_comment(args, self.RUN, mode="note", split=True)
        self.assertEqual(len(parts), 1)
        self.assertNotIn("<li>None</li>", parts[0])
        self.assertNotIn("Gaps", parts[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
