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
from unittest.mock import AsyncMock, Mock, patch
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


class CaseTaskContracts(unittest.IsolatedAsyncioTestCase):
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
