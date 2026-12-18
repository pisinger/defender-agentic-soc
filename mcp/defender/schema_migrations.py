"""Versioned PostgreSQL schema migrations shared by the operator runner and Function startup check.

The Function imports only SCHEMA_VERSION and checks the ledger. It never executes these DDL statements.
Version 1 is the current schema snapshot for an empty database. Existing installations are baselined only
when their complete schema signature is present; partial unversioned schemas fail closed for an explicit upgrade.
"""
from __future__ import annotations

from schema_version import SCHEMA_VERSION

MIGRATION_LOCK_ID = 684215903117

_SCHEMA_V1_STATEMENTS = [
    "CREATE TABLE IF NOT EXISTS mcp_cache (cache_key text PRIMARY KEY, payload jsonb NOT NULL, expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now())",
    "CREATE INDEX IF NOT EXISTS mcp_cache_expiry ON mcp_cache (expires_at)",
    "CREATE TABLE IF NOT EXISTS mcp_leases (lease_key text PRIMARY KEY, owner text NOT NULL, expires_at timestamptz NOT NULL)",
    "CREATE TABLE IF NOT EXISTS investigation_checkpoints (tenant_scope text NOT NULL, incident_id text NOT NULL, state text NOT NULL CHECK (state IN ('active','completed')), payload jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL, PRIMARY KEY (tenant_scope, incident_id))",
    # One row per Foundry agent run (trace ID from the traceparent header).
    "CREATE TABLE IF NOT EXISTS investigation_runs (trace_id text PRIMARY KEY, tenant_scope text NOT NULL, incident_id text, status text NOT NULL CHECK (status IN ('in_progress','incomplete','completed','abandoned','superseded')), agent_name text, agent_version text, started_at timestamptz NOT NULL DEFAULT now(), last_step_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz, step_count integer NOT NULL DEFAULT 0, proposal jsonb, incident_fingerprint jsonb)",
    "CREATE INDEX IF NOT EXISTS investigation_runs_incident ON investigation_runs (tenant_scope, incident_id, started_at DESC)",
    # Working memory: one row per tool call. result/args_digest are cleared when the reuse TTL ends (ledger stays).
    "CREATE TABLE IF NOT EXISTS investigation_steps (step_id bigserial PRIMARY KEY, trace_id text NOT NULL REFERENCES investigation_runs(trace_id) ON DELETE CASCADE, tool text NOT NULL, args_hash text NOT NULL, args_digest text, status text NOT NULL CHECK (status IN ('ok','error','reused')), empty boolean NOT NULL DEFAULT false, ttl_seconds integer NOT NULL DEFAULT 0, result jsonb, result_bytes integer NOT NULL DEFAULT 0, duration_ms integer NOT NULL DEFAULT 0, reused_from bigint, created_at timestamptz NOT NULL DEFAULT now())",
    "ALTER TABLE investigation_steps ADD COLUMN IF NOT EXISTS sanitized_null_chars integer NOT NULL DEFAULT 0",
    "CREATE INDEX IF NOT EXISTS investigation_steps_run ON investigation_steps (trace_id, created_at)",
    "CREATE INDEX IF NOT EXISTS investigation_steps_lookup ON investigation_steps (tool, args_hash, created_at DESC) WHERE result IS NOT NULL",
    # Sanitized tool failures, including calls outside a tracked Foundry run. Never store arguments or result bodies.
    "CREATE TABLE IF NOT EXISTS mcp_tool_failures (failure_id bigserial PRIMARY KEY, tenant_scope text NOT NULL, tool text NOT NULL, trace_id text, agent_name text, agent_version text, failure_kind text NOT NULL, upstream_service text, http_status integer, exception_type text, created_at timestamptz NOT NULL DEFAULT now())",
    "CREATE INDEX IF NOT EXISTS mcp_tool_failures_recent ON mcp_tool_failures (tenant_scope, created_at DESC)",
    "ALTER TABLE mcp_tool_failures ADD COLUMN IF NOT EXISTS failure_code text NOT NULL DEFAULT 'legacy_unknown'",
    "ALTER TABLE mcp_tool_failures ADD COLUMN IF NOT EXISTS failure_stage text NOT NULL DEFAULT 'unknown'",
    "ALTER TABLE mcp_tool_failures ADD COLUMN IF NOT EXISTS retryable boolean NOT NULL DEFAULT false",
    "ALTER TABLE mcp_tool_failures ADD COLUMN IF NOT EXISTS retry_count integer NOT NULL DEFAULT 0",
    "ALTER TABLE mcp_tool_failures ADD COLUMN IF NOT EXISTS upstream_error_code text",
    "ALTER TABLE mcp_tool_failures ADD COLUMN IF NOT EXISTS upstream_request_id text",
    "ALTER TABLE mcp_tool_failures ADD COLUMN IF NOT EXISTS argument_shape jsonb NOT NULL DEFAULT '{}'::jsonb",
    "ALTER TABLE mcp_tool_failures ADD COLUMN IF NOT EXISTS tool_schema_hash text",
    "ALTER TABLE mcp_tool_failures ADD COLUMN IF NOT EXISTS build_id text",
    "ALTER TABLE investigation_checkpoints ADD COLUMN IF NOT EXISTS trace_id text",
    # Scenario = the agent's playbook (agent name). Investigation state is kept per scenario, so a general
    # incident agent does not treat a phishing run as its own completed work; step results stay shared.
    "ALTER TABLE investigation_runs ADD COLUMN IF NOT EXISTS scenario text NOT NULL DEFAULT 'default'",
    # Agent identity from x-ms-foundry-baggage (Entra agent ID), next to agent name and version.
    "ALTER TABLE investigation_runs ADD COLUMN IF NOT EXISTS agent_identity_id text",
    "UPDATE investigation_runs SET scenario = agent_name WHERE scenario = 'default' AND agent_name IS NOT NULL",
    "ALTER TABLE investigation_checkpoints ADD COLUMN IF NOT EXISTS scenario text NOT NULL DEFAULT 'default'",
    "UPDATE investigation_checkpoints c SET scenario = r.scenario FROM investigation_runs r WHERE c.trace_id = r.trace_id AND c.scenario = 'default' AND r.scenario <> 'default'",
    """DO $$ BEGIN
         IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'investigation_checkpoints_scenario_pk') THEN
           ALTER TABLE investigation_checkpoints DROP CONSTRAINT IF EXISTS investigation_checkpoints_pkey;
           ALTER TABLE investigation_checkpoints ADD CONSTRAINT investigation_checkpoints_scenario_pk PRIMARY KEY (tenant_scope, incident_id, scenario);
         END IF;
       END $$""",
    # One row per agent run (session) on an incident: which agent and version, what it did, what it concluded.
    """CREATE OR REPLACE VIEW incident_sessions AS
       SELECT r.incident_id, r.agent_name, r.agent_version, r.scenario, r.status, r.trace_id,
              r.started_at, r.finished_at, r.step_count,
              (SELECT count(*) FROM investigation_steps s WHERE s.trace_id = r.trace_id AND s.status = 'reused') AS reused_steps,
              (SELECT count(*) FROM investigation_steps s WHERE s.trace_id = r.trace_id AND s.status = 'error') AS failed_steps,
              r.proposal->>'verdict' AS verdict, r.proposal->>'confidence' AS confidence,
              r.proposal->>'status' AS proposed_status, r.agent_identity_id, r.tenant_scope
       FROM investigation_runs r""",
    # Long-term memory: org-specific knowledge across incidents (edge cases, legitimate oddities, gaps).
    "CREATE TABLE IF NOT EXISTS long_term_memory (memory_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_scope text NOT NULL, category text NOT NULL, entity_key text NOT NULL, entities text[] NOT NULL, statement text NOT NULL, evidence jsonb NOT NULL, source_incidents text[] NOT NULL DEFAULT '{}', confirmations integer NOT NULL DEFAULT 1, reviewed boolean NOT NULL DEFAULT false, status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired')), created_by text, created_trace_id text, created_at timestamptz NOT NULL DEFAULT now(), last_confirmed_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL, UNIQUE (tenant_scope, category, entity_key))",
    "CREATE INDEX IF NOT EXISTS long_term_memory_entities ON long_term_memory USING gin (entities)",
    # entities plus their parent domains, so a query for a parent or a child host finds the entry
    "ALTER TABLE long_term_memory ADD COLUMN IF NOT EXISTS match_keys text[] NOT NULL DEFAULT '{}'",
    "CREATE INDEX IF NOT EXISTS long_term_memory_match_keys ON long_term_memory USING gin (match_keys)",
    # Entity history: per user/device verdicts of earlier runs. Context and delta-hunting anchor only; a user or
    # device has no change signal like an incident, so a stored verdict never replaces a fresh assessment.
    "CREATE TABLE IF NOT EXISTS entity_findings (finding_id bigserial PRIMARY KEY, tenant_scope text NOT NULL, entity_key text NOT NULL, scenario text NOT NULL, run_key text, incident_id text, verdict text NOT NULL, confidence text NOT NULL, evidence jsonb NOT NULL, window_start timestamptz, window_end timestamptz, created_by text, created_at timestamptz NOT NULL DEFAULT now())",
    "CREATE INDEX IF NOT EXISTS entity_findings_lookup ON entity_findings (tenant_scope, entity_key, created_at DESC)",
    # Hunt history: what each threat hunt tested (hypotheses, verdicts, open leads, queries that hit), so the next
    # hunt follows up open leads and rotates instead of repeating itself. Written once per hunt run by the agent.
    "CREATE TABLE IF NOT EXISTS hunt_summaries (hunt_id bigserial PRIMARY KEY, tenant_scope text NOT NULL, scenario text NOT NULL, run_key text NOT NULL, status text NOT NULL, traffic_light text NOT NULL, window_days integer NOT NULL, summary jsonb NOT NULL, created_by text, created_at timestamptz NOT NULL DEFAULT now(), UNIQUE (tenant_scope, run_key))",
    "CREATE INDEX IF NOT EXISTS hunt_summaries_recent ON hunt_summaries (tenant_scope, scenario, created_at DESC)",
    "CREATE TABLE IF NOT EXISTS hunt_followups (followup_id bigserial PRIMARY KEY, tenant_scope text NOT NULL, source_run_key text NOT NULL, scenario text NOT NULL, request jsonb NOT NULL, status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','queued','running','completed','failed')), attempt_count integer NOT NULL DEFAULT 0, response_id text, last_status text, error_code text, scheduled_at timestamptz NOT NULL, created_by text, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), started_at timestamptz, completed_at timestamptz, UNIQUE (tenant_scope, source_run_key))",
    "CREATE INDEX IF NOT EXISTS hunt_followups_due ON hunt_followups (tenant_scope, status, scheduled_at)",
    # Tenant footprint: what this tenant runs (OS and server versions, software, network devices, cloud and
    # sign-in apps), as counts only. Rows come from server-side inventory queries, never from model text.
    "CREATE TABLE IF NOT EXISTS tenant_footprint (tenant_scope text NOT NULL, category text NOT NULL, name text NOT NULL, version text NOT NULL DEFAULT '', device_type text NOT NULL DEFAULT '', count integer NOT NULL DEFAULT 0, detail text, source text NOT NULL, first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (tenant_scope, category, name, version, device_type))",
    "ALTER TABLE tenant_footprint ALTER COLUMN count TYPE double precision USING count::double precision",
    "CREATE INDEX IF NOT EXISTS tenant_footprint_seen ON tenant_footprint (tenant_scope, category, last_seen DESC)",
    # Cached source schemas: populated by the jobs app from Defender getschema and Log Analytics metadata.
    # Agents read these rows instead of issuing live schema-discovery queries.
    "CREATE TABLE IF NOT EXISTS data_source_schemas (tenant_scope text NOT NULL, source text NOT NULL, table_name text NOT NULL, table_description text, columns jsonb NOT NULL DEFAULT '[]', fetched_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (tenant_scope, source, table_name))",
    "CREATE INDEX IF NOT EXISTS data_source_schemas_fetched ON data_source_schemas (tenant_scope, source, fetched_at DESC)",
    # Ingestion history: records (Defender) or MB (Sentinel) per table and action type per complete UTC day, for
    # spike / drop / silence / new detection. Counts only; written by the server's timer.
    "CREATE TABLE IF NOT EXISTS ingestion_daily (tenant_scope text NOT NULL, source text NOT NULL, table_name text NOT NULL, action_type text NOT NULL DEFAULT '', day date NOT NULL, value bigint NOT NULL, unit text NOT NULL, PRIMARY KEY (tenant_scope, source, table_name, action_type, day))",
    # Closed incidents: what analysts decided (classification, determination, closing comments) next to what the
    # agents proposed, so later runs learn from real outcomes. Written by the server's timer, never by the model.
    "CREATE TABLE IF NOT EXISTS closed_incidents (tenant_scope text NOT NULL, incident_id text NOT NULL, title text, severity text, classification text, determination text, created_at timestamptz, closed_at timestamptz, alert_titles jsonb NOT NULL DEFAULT '[]', service_sources jsonb NOT NULL DEFAULT '[]', detection_sources jsonb NOT NULL DEFAULT '[]', techniques jsonb NOT NULL DEFAULT '[]', entities jsonb NOT NULL DEFAULT '[]', closing_comments jsonb NOT NULL DEFAULT '[]', ai_verdict text, ai_confidence text, ai_agent text, agreement text, fetched_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (tenant_scope, incident_id))",
    "ALTER TABLE closed_incidents ADD COLUMN IF NOT EXISTS resolve_comment text",
    "CREATE INDEX IF NOT EXISTS closed_incidents_closed ON closed_incidents (tenant_scope, closed_at DESC)",
    "CREATE INDEX IF NOT EXISTS closed_incidents_titles ON closed_incidents USING gin (alert_titles)",
    "CREATE INDEX IF NOT EXISTS closed_incidents_entities ON closed_incidents USING gin (entities)",
    # Alert history per entity (user, device, IP, AI agent, service principal, app, cloud resource, image) per day,
    # kept a year: often / first-time / rarely / surging alerted entities. Written by the server's timer.
    "CREATE TABLE IF NOT EXISTS entity_alert_daily (tenant_scope text NOT NULL, entity_key text NOT NULL, kind text NOT NULL, day date NOT NULL, alerts integer NOT NULL, high integer NOT NULL DEFAULT 0, titles jsonb NOT NULL DEFAULT '[]', sources jsonb NOT NULL DEFAULT '[]', roles jsonb NOT NULL DEFAULT '[]', PRIMARY KEY (tenant_scope, entity_key, day))",
    "CREATE INDEX IF NOT EXISTS entity_alert_daily_day ON entity_alert_daily (tenant_scope, day)",
    "CREATE TABLE IF NOT EXISTS job_state (tenant_scope text NOT NULL, job text NOT NULL, value text, updated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (tenant_scope, job))",
    "CREATE TABLE IF NOT EXISTS tenant_discovery_state (tenant_scope text PRIMARY KEY, state text NOT NULL CHECK (state IN ('warming','ready')), reason text NOT NULL, generation integer NOT NULL DEFAULT 1, heartbeat_at timestamptz, started_at timestamptz NOT NULL DEFAULT now(), core_inventory_at timestamptz, core_queries_ok integer NOT NULL DEFAULT 0, core_queries_total integer NOT NULL DEFAULT 0, active_schema_tables integer NOT NULL DEFAULT 0, cached_schema_tables integer NOT NULL DEFAULT 0, schema_target integer NOT NULL DEFAULT 0, last_error text, ready_at timestamptz, updated_at timestamptz NOT NULL DEFAULT now())",
    "CREATE TABLE IF NOT EXISTS ingestion_days (tenant_scope text NOT NULL, source text NOT NULL, kind text NOT NULL, day date NOT NULL, fetched_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (tenant_scope, source, kind, day))",
    # What this agent has already told the analyst on an incident (cumulative content of its AI comments), so a
    # re-investigation comments only the delta. Updated only after a comment was written.
    "CREATE TABLE IF NOT EXISTS incident_comment_state (tenant_scope text NOT NULL, incident_id text NOT NULL, scenario text NOT NULL, content jsonb NOT NULL, comments integer NOT NULL DEFAULT 1, trace_id text, updated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (tenant_scope, incident_id, scenario))",
]

def _migrate_schema_v1(cur):
    """Additive column changes for tables created by older versions (idempotent)."""
    cur.execute("SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'entity_alert_daily'")
    cols = {r[0] for r in cur.fetchall()}
    if "medium" not in cols:
        # Severity split (high / medium / low / informational). Existing days only have the high count: forget them as
        # fetched, so the jobs app refetches the last 29 days (Advanced Hunting retention) with every severity.
        for col in ("medium", "low", "informational"):
            cur.execute(f"ALTER TABLE entity_alert_daily ADD COLUMN IF NOT EXISTS {col} integer NOT NULL DEFAULT 0")
        cur.execute("DELETE FROM ingestion_days WHERE source = 'entity_alerts'")
    # Which tables (or table/action pairs) a fetched day covered, so the bookkeeping row is readable on its own.
    cur.execute("ALTER TABLE ingestion_days ADD COLUMN IF NOT EXISTS tables jsonb NOT NULL DEFAULT '[]'")
    cur.execute("ALTER TABLE ingestion_days ADD COLUMN IF NOT EXISTS row_count integer NOT NULL DEFAULT 0")
    # investigation_notes: table of an earlier version, no longer used (findings live in investigation_checkpoints,
    # entity_findings and incident_comment_state). Dropped only when empty, so no data is ever lost by this cleanup.
    # Use dynamic SQL: a static reference to investigation_notes is resolved by PostgreSQL
    # even when the IF condition is false, which breaks fresh databases without that legacy table.
    cur.execute("""DO $$ DECLARE is_empty boolean;
                   BEGIN
                     IF to_regclass('investigation_notes') IS NOT NULL THEN
                       EXECUTE 'SELECT NOT EXISTS (SELECT 1 FROM investigation_notes)' INTO is_empty;
                       IF is_empty THEN EXECUTE 'DROP TABLE investigation_notes'; END IF;
                     END IF;
                   END $$""")

_REQUIRED_RELATIONS = {
    "mcp_cache", "mcp_leases", "investigation_checkpoints", "investigation_runs",
    "investigation_steps", "mcp_tool_failures", "incident_sessions", "long_term_memory",
    "entity_findings", "hunt_summaries", "hunt_followups", "tenant_footprint",
    "data_source_schemas", "ingestion_daily", "closed_incidents", "entity_alert_daily",
    "job_state", "tenant_discovery_state", "ingestion_days", "incident_comment_state",
}
_REQUIRED_COLUMNS = {
    "mcp_cache": {"cache_key", "payload", "expires_at", "created_at"},
    "mcp_leases": {"lease_key", "owner", "expires_at"},
    "investigation_checkpoints": {"tenant_scope", "incident_id", "state", "payload", "updated_at", "expires_at", "trace_id", "scenario"},
    "investigation_runs": {"trace_id", "tenant_scope", "incident_id", "status", "agent_name", "agent_version", "started_at", "last_step_at", "finished_at", "step_count", "proposal", "incident_fingerprint", "scenario", "agent_identity_id"},
    "investigation_steps": {"step_id", "trace_id", "tool", "args_hash", "args_digest", "status", "empty", "ttl_seconds", "result", "result_bytes", "duration_ms", "reused_from", "created_at", "sanitized_null_chars"},
    "mcp_tool_failures": {"failure_id", "tenant_scope", "tool", "trace_id", "agent_name", "agent_version", "failure_kind", "upstream_service", "http_status", "exception_type", "created_at", "failure_code", "failure_stage", "retryable", "retry_count", "upstream_error_code", "upstream_request_id", "argument_shape", "tool_schema_hash", "build_id"},
    "incident_sessions": {"incident_id", "agent_name", "agent_version", "scenario", "status", "trace_id", "started_at", "finished_at", "step_count", "reused_steps", "failed_steps", "verdict", "confidence", "proposed_status", "agent_identity_id", "tenant_scope"},
    "long_term_memory": {"memory_id", "tenant_scope", "category", "entity_key", "entities", "statement", "evidence", "source_incidents", "confirmations", "reviewed", "status", "created_by", "created_trace_id", "created_at", "last_confirmed_at", "expires_at", "match_keys"},
    "entity_findings": {"finding_id", "tenant_scope", "entity_key", "scenario", "run_key", "incident_id", "verdict", "confidence", "evidence", "window_start", "window_end", "created_by", "created_at"},
    "hunt_summaries": {"hunt_id", "tenant_scope", "scenario", "run_key", "status", "traffic_light", "window_days", "summary", "created_by", "created_at"},
    "hunt_followups": {"followup_id", "tenant_scope", "source_run_key", "scenario", "request", "status", "attempt_count", "response_id", "last_status", "error_code", "scheduled_at", "created_by", "created_at", "updated_at", "started_at", "completed_at"},
    "tenant_footprint": {"tenant_scope", "category", "name", "version", "device_type", "count", "detail", "source", "first_seen", "last_seen"},
    "data_source_schemas": {"tenant_scope", "source", "table_name", "table_description", "columns", "fetched_at"},
    "ingestion_daily": {"tenant_scope", "source", "table_name", "action_type", "day", "value", "unit"},
    "closed_incidents": {"tenant_scope", "incident_id", "title", "severity", "classification", "determination", "created_at", "closed_at", "alert_titles", "service_sources", "detection_sources", "techniques", "entities", "closing_comments", "ai_verdict", "ai_confidence", "ai_agent", "agreement", "fetched_at", "resolve_comment"},
    "entity_alert_daily": {"tenant_scope", "entity_key", "kind", "day", "alerts", "high", "medium", "low", "informational", "titles", "sources", "roles"},
    "job_state": {"tenant_scope", "job", "value", "updated_at"},
    "tenant_discovery_state": {"tenant_scope", "state", "reason", "generation", "heartbeat_at", "started_at", "core_inventory_at", "core_queries_ok", "core_queries_total", "active_schema_tables", "cached_schema_tables", "schema_target", "last_error", "ready_at", "updated_at"},
    "ingestion_days": {"tenant_scope", "source", "kind", "day", "fetched_at", "tables", "row_count"},
    "incident_comment_state": {"tenant_scope", "incident_id", "scenario", "content", "comments", "trace_id", "updated_at"},
}
_REQUIRED_INDEXES = {
    "mcp_cache_expiry", "investigation_runs_incident", "investigation_steps_run",
    "investigation_steps_lookup", "mcp_tool_failures_recent", "long_term_memory_entities",
    "long_term_memory_match_keys", "entity_findings_lookup", "hunt_summaries_recent",
    "hunt_followups_due", "tenant_footprint_seen", "data_source_schemas_fetched",
    "closed_incidents_closed", "closed_incidents_titles", "closed_incidents_entities",
    "entity_alert_daily_day",
}
_REQUIRED_KEY_CONSTRAINTS = {
    "mcp_cache": {"PRIMARY KEY (cache_key)"},
    "mcp_leases": {"PRIMARY KEY (lease_key)"},
    "investigation_checkpoints": {"PRIMARY KEY (tenant_scope, incident_id, scenario)"},
    "investigation_runs": {"PRIMARY KEY (trace_id)"},
    "investigation_steps": {"PRIMARY KEY (step_id)", "FOREIGN KEY (trace_id) REFERENCES investigation_runs(trace_id) ON DELETE CASCADE"},
    "mcp_tool_failures": {"PRIMARY KEY (failure_id)"},
    "long_term_memory": {"PRIMARY KEY (memory_id)", "UNIQUE (tenant_scope, category, entity_key)"},
    "entity_findings": {"PRIMARY KEY (finding_id)"},
    "hunt_summaries": {"PRIMARY KEY (hunt_id)", "UNIQUE (tenant_scope, run_key)"},
    "hunt_followups": {"PRIMARY KEY (followup_id)", "UNIQUE (tenant_scope, source_run_key)"},
    "tenant_footprint": {"PRIMARY KEY (tenant_scope, category, name, version, device_type)"},
    "data_source_schemas": {"PRIMARY KEY (tenant_scope, source, table_name)"},
    "ingestion_daily": {"PRIMARY KEY (tenant_scope, source, table_name, action_type, day)"},
    "closed_incidents": {"PRIMARY KEY (tenant_scope, incident_id)"},
    "entity_alert_daily": {"PRIMARY KEY (tenant_scope, entity_key, day)"},
    "job_state": {"PRIMARY KEY (tenant_scope, job)"},
    "tenant_discovery_state": {"PRIMARY KEY (tenant_scope)"},
    "ingestion_days": {"PRIMARY KEY (tenant_scope, source, kind, day)"},
    "incident_comment_state": {"PRIMARY KEY (tenant_scope, incident_id, scenario)"},
}


def schema_is_empty(cur):
    cur.execute("SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() "
                "AND table_name <> 'mcp_schema_migrations' LIMIT 1")
    return cur.fetchone() is None


def baseline_is_current(cur):
    """Check the current schema signature before adopting an existing unversioned database."""
    cur.execute("SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema()")
    relations = {row[0] for row in cur.fetchall()}
    if not _REQUIRED_RELATIONS.issubset(relations):
        return False
    cur.execute("SELECT table_name,column_name FROM information_schema.columns WHERE table_schema=current_schema()")
    columns = {}
    for table, column in cur.fetchall():
        columns.setdefault(table, set()).add(column)
    if any(not required.issubset(columns.get(table, set())) for table, required in _REQUIRED_COLUMNS.items()):
        return False
    cur.execute("SELECT indexname FROM pg_indexes WHERE schemaname=current_schema()")
    indexes = {row[0] for row in cur.fetchall()}
    if not _REQUIRED_INDEXES.issubset(indexes):
        return False
    cur.execute("SELECT t.relname, pg_get_constraintdef(c.oid) FROM pg_constraint c "
                "JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace "
                "WHERE n.nspname=current_schema() AND c.contype IN ('p','u','f')")
    constraints = {}
    for table, definition in cur.fetchall():
        normalized = " ".join(definition.split())
        constraints.setdefault(table, set()).add(normalized)
    if any(not expected.issubset(constraints.get(table, set()))
           for table, expected in _REQUIRED_KEY_CONSTRAINTS.items()):
        return False
    cur.execute("SELECT data_type FROM information_schema.columns WHERE table_schema=current_schema() "
                "AND table_name='tenant_footprint' AND column_name='count'")
    row = cur.fetchone()
    return bool(row and row[0] == 'double precision')


def apply_schema_migration(cur, version):
    """Apply one migration. Add a new numbered branch and increment SCHEMA_VERSION for future changes."""
    if version == 9:
        # Per-incident work list: every entity assigned to a specialist, with its status, so depth coverage of all
        # attached assets continues across A2A turns and follow-up runs instead of depending on model memory.
        cur.execute("""CREATE TABLE incident_entity_work (
            tenant_scope text NOT NULL,
            incident_id text NOT NULL,
            scenario text NOT NULL,
            entity_key text NOT NULL,
            display text NOT NULL,
            priority integer NOT NULL DEFAULT 50,
            status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','done','not_assessable')),
            verdict text CHECK (verdict IS NULL OR verdict IN ('malicious','suspicious','benign','inconclusive')),
            summary text,
            assigned_trace text,
            done_trace text,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            expires_at timestamptz NOT NULL DEFAULT now() + interval '30 days',
            PRIMARY KEY (tenant_scope, incident_id, scenario, entity_key)
        )""")
        cur.execute("CREATE INDEX incident_entity_work_open ON incident_entity_work (tenant_scope, incident_id, scenario, status, priority)")
        cur.execute("CREATE INDEX incident_entity_work_expiry ON incident_entity_work (expires_at)")
        return
    if version == 8:
        # Keep the existing Server cohort while giving Workstations their own current-state rows and metadata.
        cur.execute("ALTER TABLE exploitable_cve_snapshot_state DROP CONSTRAINT IF EXISTS exploitable_cve_snapshot_state_pkey")
        cur.execute("ALTER TABLE exploitable_cve_snapshot_state ADD PRIMARY KEY (tenant_scope, device_type)")
        cur.execute("ALTER TABLE exploitable_cve_devices DROP CONSTRAINT IF EXISTS exploitable_cve_devices_pkey")
        cur.execute("ALTER TABLE exploitable_cve_devices ADD PRIMARY KEY (tenant_scope, device_type, device_id)")
        cur.execute("DROP INDEX IF EXISTS exploitable_cve_devices_risk")
        cur.execute("CREATE INDEX exploitable_cve_devices_risk ON exploitable_cve_devices (tenant_scope, device_type, risk_score DESC)")
        cur.execute("DROP INDEX IF EXISTS exploitable_cve_devices_name")
        cur.execute("CREATE INDEX exploitable_cve_devices_name ON exploitable_cve_devices (tenant_scope, device_type, lower(device_name))")
        return
    if version == 7:
        cur.execute("""CREATE TABLE exploitable_cve_snapshot_state (
            tenant_scope text PRIMARY KEY,
            source_query text NOT NULL,
            device_type text NOT NULL,
            observed_at timestamptz NOT NULL,
            asset_count integer NOT NULL DEFAULT 0,
            trace_id text
        )""")
        cur.execute("""CREATE TABLE exploitable_cve_devices (
            tenant_scope text NOT NULL,
            device_id text NOT NULL,
            device_name text NOT NULL,
            device_type text NOT NULL,
            risk_score integer NOT NULL,
            details jsonb NOT NULL,
            observed_at timestamptz NOT NULL,
            PRIMARY KEY (tenant_scope, device_id)
        )""")
        cur.execute("CREATE INDEX exploitable_cve_devices_risk ON exploitable_cve_devices (tenant_scope, risk_score DESC)")
        cur.execute("CREATE INDEX exploitable_cve_devices_name ON exploitable_cve_devices (tenant_scope, lower(device_name))")
        return
    if version == 6:
        cur.execute("""CREATE TABLE hunt_campaign_queries (
            tenant_scope text NOT NULL,
            campaign_id text NOT NULL,
            query_fingerprint text NOT NULL,
            query_text text NOT NULL,
            hypothesis text NOT NULL,
            tables text[] NOT NULL DEFAULT '{}',
            state text NOT NULL CHECK (state IN ('proposed','validated','executed','failed','rejected')),
            result_summary text,
            first_seen_at timestamptz NOT NULL DEFAULT now(),
            last_seen_at timestamptz NOT NULL DEFAULT now(),
            trace_id text,
            created_by text,
            expires_at timestamptz NOT NULL,
            PRIMARY KEY (tenant_scope, campaign_id, query_fingerprint)
        )""")
        cur.execute("CREATE INDEX hunt_campaign_queries_recent ON hunt_campaign_queries (tenant_scope, campaign_id, last_seen_at DESC)")
        return
    if version == 5:
        # A dispatcher-triggered incomplete retry must skip cached evidence results across MCP requests.
        cur.execute("ALTER TABLE investigation_runs ADD COLUMN IF NOT EXISTS force_refresh boolean NOT NULL DEFAULT false")
        return
    if version == 4:
        # Start of the current A2A call of a run; the same specialist can be called twice in one trace.
        cur.execute("ALTER TABLE investigation_runs ADD COLUMN IF NOT EXISTS segment_started_at timestamptz")
        cur.execute("UPDATE investigation_runs SET segment_started_at = started_at WHERE segment_started_at IS NULL")
        cur.execute("ALTER TABLE investigation_runs ALTER COLUMN segment_started_at SET DEFAULT now()")
        cur.execute("ALTER TABLE investigation_runs ALTER COLUMN segment_started_at SET NOT NULL")
        return
    if version == 3:
        cur.execute("""CREATE TABLE mcp_write_operations (
            operation_id uuid PRIMARY KEY,
            tenant_scope text NOT NULL,
            tool text NOT NULL,
            operation_key text NOT NULL,
            run_key text NOT NULL,
            status text NOT NULL CHECK (status IN ('reserved','succeeded','unknown','rejected')),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            expires_at timestamptz NOT NULL
        )""")
        cur.execute("CREATE INDEX mcp_write_operations_dedupe ON mcp_write_operations (tenant_scope, tool, operation_key, expires_at)")
        cur.execute("CREATE INDEX mcp_write_operations_run ON mcp_write_operations (tenant_scope, tool, run_key, created_at)")
        return
    if version == 2:
        cur.execute("""CREATE TABLE IF NOT EXISTS incident_dispatch_queue (
            tenant_scope text NOT NULL,
            incident_id text NOT NULL,
            state_hash text NOT NULL,
            reason text NOT NULL CHECK (reason IN ('new','changed')),
            status text NOT NULL CHECK (status IN ('queued','running','deferred','completed','failed','skipped')),
            attempt_count integer NOT NULL DEFAULT 0,
            queue_message_id text,
            response_id text,
            error_type text,
            next_attempt_at timestamptz,
            queued_at timestamptz NOT NULL DEFAULT now(),
            started_at timestamptz,
            finished_at timestamptz,
            updated_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (tenant_scope, incident_id, state_hash)
        )""")
        cur.execute("CREATE INDEX IF NOT EXISTS incident_dispatch_queue_status ON incident_dispatch_queue (tenant_scope, status, updated_at DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS incident_dispatch_queue_incident ON incident_dispatch_queue (tenant_scope, incident_id, queued_at DESC)")
        return
    if version != 1:
        raise ValueError(f"Unknown PostgreSQL schema migration version: {version}")
    for statement in _SCHEMA_V1_STATEMENTS:
        cur.execute(statement)
    _migrate_schema_v1(cur)

