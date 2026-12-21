"""PostgreSQL-backed shared state for the MCP Function workers.

The connection is lazy so local development and deployments without PostgreSQL retain
the existing behavior. Database-backed features fail closed only when explicitly enabled.
Authentication is Microsoft Entra ID only: the managed identity token is the password.
"""
import json
import logging
import os
import re
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from schema_version import SCHEMA_VERSION

_pool = None
_pool_lock = threading.Lock()
_schema_ready = False
_schema_lock = threading.Lock()
_RETENTION_LOCK_ID = 684215903118
_PRUNE_BATCH_SIZE = 100
_PRUNE_STEP_BATCH_SIZE = 10
_PRUNE_RUN_BATCH_SIZE = 25
_PRUNE_ABANDONED_RUN_BATCH_SIZE = 150
_credential = None
_token = None
_token_lock = threading.Lock()
# Cold start only: until this process has had one successful checkout, a checkout timeout opens a short window in
# which best-effort state (step reuse lookups, caches, hunting admission) is skipped, so a cold or unreachable
# database costs one wait instead of one per call. A busy but healthy pool never opens it. Write gates, leases, run
# registration, the step ledger (write caps and run state read it) and memory saves never use it and always wait.
_BEST_EFFORT_SKIP_SECONDS = 30
_unready_until = 0.0
_ever_connected = False
_first_connect_logged = False


class StateUnavailable(RuntimeError):
    """Best-effort PostgreSQL state skipped because a recent checkout timed out."""

# Microsoft Entra ID token audience for Azure Database for PostgreSQL.
_PG_SCOPE = "https://ossrdbms-aad.database.windows.net/.default"


def _confidence_api_value(value):
    """Return current numeric confidence scores as JSON numbers; retain categorical legacy history as-is."""
    if isinstance(value, str) and value.isdigit():
        score = int(value)
        if 0 <= score <= 99:
            return score
    return value


def enabled():
    return bool(os.getenv("POSTGRES_HOST") and os.getenv("POSTGRES_USER"))


def _entra_password():
    """Access token of the Function's managed identity, used as the PostgreSQL password.

    Tokens are only checked at connect time, so open connections outlive the token; a fresh
    token is fetched for new connections once the cached one is within 5 minutes of expiry.
    """
    global _credential, _token
    with _token_lock:
        if _token is None or _token.expires_on - 300 <= time.time():
            if _credential is None:
                if os.getenv("IDENTITY_ENDPOINT"):
                    # In Azure: the managed identity directly. DefaultAzureCredential probes other credential
                    # types first, which costs time on a cold instance. No client ID = system-assigned identity,
                    # which is the PostgreSQL login (role = Function App name).
                    from azure.identity import ManagedIdentityCredential
                    client_id = os.getenv("POSTGRES_IDENTITY_CLIENT_ID") or os.getenv("AZURE_CLIENT_ID") or None
                    _credential = ManagedIdentityCredential(client_id=client_id) if client_id else ManagedIdentityCredential()
                else:
                    from azure.identity import DefaultAzureCredential
                    _credential = DefaultAzureCredential()
            _token = _credential.get_token(_PG_SCOPE)
        return _token.token


def _get_pool():
    global _pool
    if not enabled():
        return None
    if _pool is None:
        with _pool_lock:
            if _pool is None:
                import psycopg
                from psycopg_pool import ConnectionPool

                class EntraConnection(psycopg.Connection):
                    @classmethod
                    def connect(cls, conninfo="", **kwargs):
                        global _first_connect_logged
                        started = time.monotonic()
                        kwargs["password"] = _entra_password()
                        token_ms = round((time.monotonic() - started) * 1000)
                        conn = super().connect(conninfo, **kwargs)
                        total_ms = round((time.monotonic() - started) * 1000)
                        if not _first_connect_logged or total_ms > 2000:
                            (logging.warning if total_ms > 2000 else logging.info)(
                                "PostgreSQL connect: first=%s token_ms=%s connect_ms=%s total_ms=%s",
                                not _first_connect_logged, token_ms, total_ms - token_ms, total_ms)
                            _first_connect_logged = True
                        return conn

                schema = os.getenv("POSTGRES_SCHEMA", "mcp")
                conninfo = psycopg.conninfo.make_conninfo(
                    host=os.environ["POSTGRES_HOST"], port=5432,
                    dbname=os.getenv("POSTGRES_DATABASE", "defender_mcp"),
                    user=os.environ["POSTGRES_USER"], sslmode="require",
                    options=f"-c search_path={schema}" + (f" -c role={os.environ['POSTGRES_SET_ROLE']}" if os.getenv("POSTGRES_SET_ROLE") else ""))
                # POSTGRES_SET_ROLE (jobs app): log in as its own Entra role, then act as the MCP role that owns the schema,
                # so objects both apps use always have one owner.
                pool_max = int(os.getenv("POSTGRES_POOL_MAX", "1"))
                pool_timeout = float(os.getenv("POSTGRES_POOL_TIMEOUT_SECONDS", "10"))
                if pool_max != 1:
                    raise ValueError("POSTGRES_POOL_MAX must be 1 to stay within the configured PostgreSQL connection budget")
                if not 1 <= pool_timeout <= 30:
                    raise ValueError("POSTGRES_POOL_TIMEOUT_SECONDS must be between 1 and 30")
                _pool = ConnectionPool(conninfo, connection_class=EntraConnection,
                                       min_size=0, max_size=pool_max, timeout=pool_timeout,
                                       max_lifetime=3000, kwargs={"autocommit": False}, open=True)
                logging.info("PostgreSQL pool opened: app_role=%s max_size=%s checkout_timeout_seconds=%s",
                             os.getenv("APP_ROLE", "unknown"), pool_max, pool_timeout)
    _ensure_schema(_pool)
    return _pool


def _ensure_schema(pool):
    """Check that deployment migrations match this worker; never mutate schema at runtime."""
    global _schema_ready
    if _schema_ready:
        return
    with _schema_lock:
        if _schema_ready:
            return
        started = time.monotonic()
        try:
            with _instrumented_connection(pool) as conn, conn.cursor() as cur:
                cur.execute("SELECT to_regclass('mcp.mcp_schema_migrations')")
                if cur.fetchone()[0] is None:
                    raise RuntimeError("PostgreSQL schema migrations are missing; run scripts/deploy.ps1.")
                cur.execute("SELECT COALESCE(MAX(version), 0) FROM mcp.mcp_schema_migrations")
                applied_version = int(cur.fetchone()[0])
                if applied_version != SCHEMA_VERSION:
                    raise RuntimeError(
                        "PostgreSQL schema version mismatch "
                        f"(database={applied_version}, code={SCHEMA_VERSION}); "
                        "run scripts/deploy.ps1 before starting this Function."
                    )
                conn.commit()
            _schema_ready = True
            logging.info("PostgreSQL schema check passed: version=%s elapsed_ms=%s", SCHEMA_VERSION,
                         round((time.monotonic() - started) * 1000))
        except Exception as exc:
            sqlstate = getattr(exc, "sqlstate", None)
            logging.error("PostgreSQL schema version check failed (type=%s, sqlstate=%s)",
                          type(exc).__name__, sqlstate if isinstance(sqlstate, str) else "unknown")
            raise


def tool_failure_record(tenant_scope, tool, trace_id=None, agent_name=None, agent_version=None,
                        failure_kind="unexpected", upstream_service=None, http_status=None, exception_type=None,
                        failure_code="unexpected_failure", failure_stage="handler", retryable=False, retry_count=0,
                        upstream_error_code=None, upstream_request_id=None, argument_shape=None,
                        tool_schema_hash=None, build_id=None):
    """Record safe failure diagnostics; never persist argument values, output, or exception text."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO mcp_tool_failures
                       (tenant_scope,tool,trace_id,agent_name,agent_version,failure_kind,upstream_service,http_status,
                        exception_type,failure_code,failure_stage,retryable,upstream_error_code,upstream_request_id,
                        retry_count,argument_shape,tool_schema_hash,build_id)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s)""",
                    (tenant_scope, tool, trace_id, agent_name, agent_version, failure_kind,
                     upstream_service, http_status, exception_type, failure_code, failure_stage, bool(retryable),
                     upstream_error_code, upstream_request_id, max(0, int(retry_count)), json.dumps(argument_shape or {}),
                     tool_schema_hash, build_id))
        cur.execute("DELETE FROM mcp_tool_failures WHERE tenant_scope=%s AND created_at < now() - interval '90 days'",
                    (tenant_scope,))
        conn.commit()


def recent_tool_failures(tenant_scope, lookback_hours=24, limit=100):
    """Recent sanitized MCP tool failures for health reporting."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*),count(DISTINCT trace_id) FROM mcp_tool_failures WHERE tenant_scope=%s AND created_at > now() - (%s * interval '1 hour')",
                    (tenant_scope, int(lookback_hours)))
        total, unique_runs = map(int, cur.fetchone())
        cur.execute("""SELECT tool,trace_id,agent_name,agent_version,failure_kind,upstream_service,http_status,exception_type,
                              failure_code,failure_stage,retryable,upstream_error_code,upstream_request_id,argument_shape,
                              tool_schema_hash,build_id,retry_count,created_at
                       FROM mcp_tool_failures WHERE tenant_scope=%s AND created_at > now() - (%s * interval '1 hour')
                       ORDER BY created_at DESC LIMIT %s""", (tenant_scope, int(lookback_hours), int(limit)))
        rows = cur.fetchall()
        cur.execute("""SELECT tool,failure_code,failure_stage,upstream_service,http_status,retryable,
                              tool_schema_hash,build_id,count(*),count(DISTINCT trace_id),max(retry_count),max(created_at)
                       FROM mcp_tool_failures WHERE tenant_scope=%s AND created_at > now() - (%s * interval '1 hour')
                       GROUP BY 1,2,3,4,5,6,7,8 ORDER BY count(*) DESC,max(created_at) DESC LIMIT 20""",
                    (tenant_scope, int(lookback_hours)))
        groups = cur.fetchall()
        cur.execute("""SELECT date_trunc('day',created_at),count(*) FROM mcp_tool_failures
                       WHERE tenant_scope=%s AND created_at > now() - (%s * interval '1 hour')
                       GROUP BY 1 ORDER BY 1 DESC LIMIT 14""", (tenant_scope, int(lookback_hours)))
        daily = cur.fetchall()
        conn.commit()
    failures = [{"tool": r[0], "run_id": r[1], "trace_id": r[1].split(":", 1)[0] if r[1] else None,
                 "scenario": r[1].split(":", 1)[1] if r[1] and ":" in r[1] else None, "agent_name": r[2],
                 "agent_version": r[3], "failure_kind": r[4], "upstream_service": r[5], "http_status": r[6],
                 "exception_type": r[7], "failure_code": r[8], "failure_stage": r[9], "retryable": r[10],
                 "upstream_error_code": r[11], "upstream_request_id": r[12], "argument_shape": r[13],
                 "tool_schema_hash": r[14], "build_id": r[15], "retry_count": r[16], "created_at": r[17]} for r in rows]
    failure_groups = [{"tool": r[0], "failure_code": r[1], "failure_stage": r[2], "upstream_service": r[3],
                       "http_status": r[4], "retryable": r[5], "tool_schema_hash": r[6], "build_id": r[7],
                       "count": r[8], "affected_runs": r[9], "max_retry_count": r[10], "last_seen": r[11]} for r in groups]
    failures_by_day = [{"day": r[0].date().isoformat(), "count": r[1]} for r in daily]
    return {"total": total, "truncated": total > limit, "failures": failures,
            "unique_affected_runs": unique_runs, "failure_groups": failure_groups,
            "failures_by_day": failures_by_day}


@contextmanager
def connection():
    pool = _get_pool()
    if pool is None:
        raise RuntimeError("PostgreSQL is not configured")
    with _instrumented_connection(pool) as conn:
        yield conn


def best_effort_ready():
    """False while best-effort state is skipped after a recent checkout timeout."""
    return not (_unready_until and time.monotonic() < _unready_until)


@contextmanager
def best_effort_connection():
    """Connection for state whose loss only costs a cache hit or a ledger row; never for writes or gates."""
    if not best_effort_ready():
        raise StateUnavailable("PostgreSQL not ready; best-effort state skipped")
    with connection() as conn:
        yield conn


def warm_in_background(max_seconds=120):
    """Open the pool, its one connection and the schema check before the first request needs them."""
    if not enabled():
        return None

    def run():
        started = time.monotonic()
        attempt = 0
        while time.monotonic() - started < max_seconds:
            attempt += 1
            try:
                with connection() as conn, conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    cur.fetchone()
                    conn.commit()
                logging.info("PostgreSQL warm-up done: attempts=%s elapsed_ms=%s", attempt,
                             round((time.monotonic() - started) * 1000))
                return
            except Exception as exc:
                logging.warning("PostgreSQL warm-up attempt %s failed (type=%s)", attempt, type(exc).__name__)
                if type(exc).__name__ not in ("PoolTimeout", "OperationalError"):
                    return      # schema mismatch or configuration error: retrying will not help
                time.sleep(2)
        logging.warning("PostgreSQL warm-up gave up after %s s", max_seconds)

    thread = threading.Thread(target=run, name="postgres-warmup", daemon=True)
    thread.start()
    return thread


def incident_dispatch_queue_upsert(tenant_scope, incident_id, state_hash, status, reason,
                                   attempt_increment=0, queue_message_id=None, response_id=None,
                                   error_type=None, next_attempt_at=None):
    """Mirror one incident state generation's Azure Queue lifecycle into PostgreSQL."""
    allowed_statuses = {"queued", "running", "deferred", "completed", "failed", "skipped"}
    if status not in allowed_statuses or reason not in {"new", "changed"}:
        raise ValueError("Invalid incident dispatch queue status or reason")
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO incident_dispatch_queue
                       (tenant_scope,incident_id,state_hash,reason,status,attempt_count,queue_message_id,response_id,
                        error_type,next_attempt_at,started_at,finished_at)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,
                               CASE WHEN %s='running' THEN now() END,
                               CASE WHEN %s IN ('completed','failed','skipped') THEN now() END)
                       ON CONFLICT (tenant_scope,incident_id,state_hash) DO UPDATE SET
                         reason=excluded.reason,status=excluded.status,
                         attempt_count=incident_dispatch_queue.attempt_count+excluded.attempt_count,
                         queue_message_id=COALESCE(excluded.queue_message_id,incident_dispatch_queue.queue_message_id),
                         response_id=COALESCE(excluded.response_id,incident_dispatch_queue.response_id),
                         error_type=COALESCE(excluded.error_type,incident_dispatch_queue.error_type),next_attempt_at=excluded.next_attempt_at,
                         queued_at=CASE WHEN excluded.status='queued' THEN now() ELSE incident_dispatch_queue.queued_at END,
                         started_at=CASE WHEN excluded.status='running' THEN now()
                                         ELSE incident_dispatch_queue.started_at END,
                         finished_at=CASE WHEN excluded.status IN ('completed','failed','skipped') THEN now()
                                          WHEN excluded.status IN ('queued','running','deferred') THEN NULL
                                          ELSE incident_dispatch_queue.finished_at END,
                         updated_at=now()""",
                    (tenant_scope, incident_id, state_hash, reason, status, max(0, int(attempt_increment)),
                     queue_message_id, response_id, error_type, next_attempt_at, status, status))
        conn.commit()


def incident_dispatch_queue_set_message_id(tenant_scope, incident_id, state_hash, message_id):
    """Attach the Azure Queue message ID without changing a possibly newer worker status."""
    if not message_id:
        return
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE incident_dispatch_queue SET queue_message_id=%s,updated_at=now()
                       WHERE tenant_scope=%s AND incident_id=%s AND state_hash=%s""",
                    (message_id, tenant_scope, incident_id, state_hash))
        conn.commit()


def incident_dispatch_queue_claim(tenant_scope, incident_id, state_hash, reason,
                                  running_timeout_seconds=2700, retry_delay_seconds=300):
    """Claim one incident generation without allowing concurrent Responses runs for that incident.

    The transaction-scoped advisory lock serializes short claim decisions across Function App instances;
    the durable running/deferred row coordinates work while the Responses request itself runs.
    """
    if not tenant_scope or not incident_id or not state_hash or reason not in {"new", "changed"}:
        raise ValueError("Invalid incident dispatch claim")
    timeout = max(60, min(int(running_timeout_seconds), 7200))
    delay = max(60, min(int(retry_delay_seconds), 3600))
    key = f"{tenant_scope}:{incident_id}"
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (key,))
        cur.execute("""SELECT status,response_id,error_type,started_at,next_attempt_at,attempt_count
                       FROM incident_dispatch_queue
                       WHERE tenant_scope=%s AND incident_id=%s AND state_hash=%s FOR UPDATE""",
                    (tenant_scope, incident_id, state_hash))
        row = cur.fetchone()
        if row is None:
            cur.execute("""INSERT INTO incident_dispatch_queue
                           (tenant_scope,incident_id,state_hash,reason,status)
                           VALUES (%s,%s,%s,%s,'queued')""",
                        (tenant_scope, incident_id, state_hash, reason))
            status, response_id, error_type, started_at, next_attempt_at, attempt_count = (
                "queued", None, None, None, None, 0)
        else:
            status, response_id, error_type, started_at, next_attempt_at, attempt_count = row

        cur.execute("""SELECT status,next_attempt_at FROM incident_dispatch_queue
                       WHERE tenant_scope=%s AND incident_id=%s AND state_hash<>%s
                         AND ((status='queued' AND response_id IS NOT NULL)
                              OR (status='running' AND (response_id IS NOT NULL
                                                    OR started_at>now()-(%s * interval '1 second')))
                              OR (status='deferred' AND (next_attempt_at>now()
                                  OR (response_id IS NOT NULL AND error_type='response_still_running')))
                              OR (status='failed' AND response_id IS NOT NULL
                                  AND left(error_type, length('response_status_')) <> 'response_status_'
                                  AND error_type<>'completed_without_comment'
                                  AND updated_at>now()-interval '2 hours'))
                       ORDER BY updated_at DESC LIMIT 1""",
                    (tenant_scope, incident_id, state_hash, timeout))
        other_active = cur.fetchone()
        if other_active:
            next_time = datetime.now(timezone.utc) + timedelta(seconds=delay)
            cur.execute("""UPDATE incident_dispatch_queue SET status='deferred',next_attempt_at=%s,
                           finished_at=NULL,updated_at=now()
                           WHERE tenant_scope=%s AND incident_id=%s AND state_hash=%s""",
                        (next_time, tenant_scope, incident_id, state_hash))
            conn.commit()
            return {"action": "defer_other", "response_id": response_id,
                    "next_attempt_at": next_time, "attempt_count": attempt_count}

        now = datetime.now(timezone.utc)
        action = None
        if status in {"completed", "skipped"}:
            conn.commit()
            return {"action": "terminal", "status": status, "response_id": response_id,
                    "attempt_count": attempt_count}
        if status == "failed":
            if error_type == "completed_without_comment":
                if attempt_count < 2:
                    action = "continue"  # one bounded continuation can write the saved proposal without repeating evidence work
                else:
                    conn.commit()
                    return {"action": "terminal", "status": status, "response_id": response_id,
                            "error_type": error_type, "attempt_count": attempt_count}
            elif error_type and error_type.startswith("response_status_"):
                conn.commit()
                return {"action": "terminal", "status": status, "response_id": response_id,
                        "error_type": error_type, "attempt_count": attempt_count}
            elif response_id:
                action = "resume"
            else:
                conn.commit()
                return {"action": "terminal", "status": status, "error_type": error_type,
                        "attempt_count": attempt_count}
        elif status in {"queued", "deferred"}:
            if status == "deferred" and next_attempt_at and next_attempt_at > now:
                conn.commit()
                return {"action": "wait", "response_id": response_id,
                        "error_type": error_type,
                        "next_attempt_at": next_attempt_at, "attempt_count": attempt_count}
            if error_type == "completed_without_comment":
                if attempt_count >= 2:
                    conn.commit()
                    return {"action": "terminal", "status": "failed", "response_id": response_id,
                            "error_type": error_type, "attempt_count": attempt_count}
                action = "continue"
            else:
                action = "resume" if response_id else "start"
        elif status == "running":
            is_fresh = started_at and started_at > now - timedelta(seconds=timeout)
            if is_fresh:
                if next_attempt_at and next_attempt_at > now:
                    conn.commit()
                    return {"action": "wait", "response_id": response_id,
                            "next_attempt_at": next_attempt_at, "attempt_count": attempt_count}
                next_time = now + timedelta(seconds=delay)
                cur.execute("""UPDATE incident_dispatch_queue SET next_attempt_at=%s,updated_at=now()
                               WHERE tenant_scope=%s AND incident_id=%s AND state_hash=%s""",
                            (next_time, tenant_scope, incident_id, state_hash))
                conn.commit()
                return {"action": "defer_same", "response_id": response_id,
                        "next_attempt_at": next_time, "attempt_count": attempt_count}
            if response_id:
                action = "resume"
            else:
                cur.execute("""UPDATE incident_dispatch_queue SET status='failed',
                               error_type='response_id_missing_after_start',finished_at=now(),updated_at=now()
                               WHERE tenant_scope=%s AND incident_id=%s AND state_hash=%s""",
                            (tenant_scope, incident_id, state_hash))
                conn.commit()
                return {"action": "terminal", "status": "failed",
                        "error_type": "response_id_missing_after_start", "attempt_count": attempt_count}
        else:  # queued, or a new row
            action = "start"

        cur.execute("""UPDATE incident_dispatch_queue SET status='running',
                       started_at=COALESCE(started_at,now()),next_attempt_at=NULL,finished_at=NULL,
                       error_type=CASE WHEN %s='continue' THEN error_type ELSE NULL END,updated_at=now()
                       WHERE tenant_scope=%s AND incident_id=%s AND state_hash=%s
                       RETURNING started_at,attempt_count""",
                    (action, tenant_scope, incident_id, state_hash))
        claimed = cur.fetchone()
        conn.commit()
        return {"action": action, "response_id": response_id,
                "started_at": claimed[0], "attempt_count": claimed[1]}


def incident_dispatch_queue_store_response(tenant_scope, incident_id, state_hash, response_id):
    """Persist the Foundry response ID before polling, so queue retries resume the same response."""
    if not response_id:
        raise ValueError("A response ID is required")
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE incident_dispatch_queue SET response_id=%s,attempt_count=attempt_count+1,
                       error_type=NULL,updated_at=now()
                       WHERE tenant_scope=%s AND incident_id=%s AND state_hash=%s AND status='running'""",
                    (str(response_id)[:200], tenant_scope, incident_id, state_hash))
        stored = cur.rowcount == 1
        conn.commit()
        return stored


def incident_dispatch_queue_retry_failed(tenant_scope, incident_id, state_hash, response_id):
    """Retry a confirmed failed response at most twice; unknown POST outcomes must never use this path."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE incident_dispatch_queue SET status='deferred',response_id=NULL,
                       started_at=NULL,finished_at=NULL,error_type='transient_response_failure',
                       next_attempt_at=now()+interval '300 seconds',updated_at=now()
                       WHERE tenant_scope=%s AND incident_id=%s AND state_hash=%s
                       AND status='running' AND response_id=%s AND attempt_count<3
                       RETURNING next_attempt_at""",
                    (tenant_scope, incident_id, state_hash, response_id))
        row = cur.fetchone()
        conn.commit()
        return row[0] if row else None


def incident_dispatch_queue_defer(tenant_scope, incident_id, state_hash, delay_seconds,
                                  response_id=None, error_type=None):
    """Schedule a bounded continuation while preserving any response ID and first start time."""
    delay = max(60, min(int(delay_seconds), 3600))
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE incident_dispatch_queue SET status='deferred',
                       response_id=COALESCE(%s,response_id),error_type=COALESCE(%s,error_type),
                       next_attempt_at=now()+(%s * interval '1 second'),finished_at=NULL,updated_at=now()
                       WHERE tenant_scope=%s AND incident_id=%s AND state_hash=%s
                       RETURNING next_attempt_at""",
                    (response_id, error_type, delay, tenant_scope, incident_id, state_hash))
        row = cur.fetchone()
        conn.commit()
        return row[0] if row else None


def incident_dispatch_queue_clear_next_attempt(tenant_scope, incident_id, state_hash):
    """Clear a deferral after queue delivery failed, leaving the durable work claim intact."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE incident_dispatch_queue SET next_attempt_at=NULL,updated_at=now()
                       WHERE tenant_scope=%s AND incident_id=%s AND state_hash=%s
                         AND status IN ('running','deferred')""",
                    (tenant_scope, incident_id, state_hash))
        conn.commit()


def incident_dispatch_queue_restore_pending(tenant_scope, incident_id, state_hash):
    """Restore a due queue item after sending its deferred copy failed."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE incident_dispatch_queue SET status='queued',next_attempt_at=NULL,
                       finished_at=NULL,updated_at=now()
                       WHERE tenant_scope=%s AND incident_id=%s AND state_hash=%s""",
                    (tenant_scope, incident_id, state_hash))
        conn.commit()


@contextmanager
def _instrumented_connection(pool):
    requested_at = time.monotonic()
    acquired_at = None
    timed_out = False
    checkout_error = None
    checkout_sqlstate = None
    global _unready_until, _ever_connected
    try:
        with pool.connection() as conn:
            acquired_at = time.monotonic()
            _unready_until = 0.0
            _ever_connected = True
            yield conn
    except Exception as exc:
        if acquired_at is None:
            timed_out = type(exc).__name__ == "PoolTimeout"
            if timed_out and not _ever_connected:
                _unready_until = time.monotonic() + _BEST_EFFORT_SKIP_SECONDS
            checkout_error = type(exc).__name__
            sqlstate = getattr(exc, "sqlstate", None)
            checkout_sqlstate = sqlstate if isinstance(sqlstate, str) else None
        raise
    finally:
        try:
            _log_pool_metrics(pool, requested_at, acquired_at, timed_out, checkout_error, checkout_sqlstate)
        except Exception as exc:
            logging.warning("PostgreSQL pool metrics unavailable (type=%s)", type(exc).__name__)


def _log_pool_metrics(pool, requested_at, acquired_at, timed_out, checkout_error=None, checkout_sqlstate=None):
    """Log pool wait/use metrics without query text or application data."""
    stats_after = pool.get_stats()
    elapsed_ms = max(0, round((time.monotonic() - requested_at) * 1000))
    if acquired_at is None:
        wait_ms = elapsed_ms if checkout_error else None
    else:
        wait_ms = max(0, round((acquired_at - requested_at) * 1000))
    usage_ms = None if acquired_at is None else max(0, elapsed_ms - wait_ms)
    if not checkout_error and (wait_ms or 0) < 50 and (usage_ms or 0) < 500:
        return
    log = logging.warning if checkout_error else logging.info
    log(
        "PostgreSQL pool checkout: max_size=%s pool_size=%s pool_available=%s "
        "requests_waiting=%s wait_ms=%s usage_ms=%s timed_out=%s checkout_error=%s checkout_sqlstate=%s "
        "requests_queued_total=%s requests_errors_total=%s connections_errors_total=%s",
        stats_after.get("pool_max"), stats_after.get("pool_size"),
        stats_after.get("pool_available"), stats_after.get("requests_waiting"),
        wait_ms, usage_ms, timed_out, checkout_error, checkout_sqlstate, stats_after.get("requests_queued", 0),
        stats_after.get("requests_errors", 0), stats_after.get("connections_errors", 0))


def cache_get(key):
    if not enabled():
        return None
    with best_effort_connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT payload,expires_at FROM mcp_cache WHERE cache_key=%s AND expires_at > now()", (key,))
        row = cur.fetchone()
        if row:
            conn.commit()
            return {"payload": row[0], "expires_at": row[1]}
        conn.commit()
    return None


def cache_put(key, payload, ttl_seconds):
    if not enabled() or ttl_seconds <= 0:
        return
    with best_effort_connection() as conn, conn.cursor() as cur:
        cur.execute("INSERT INTO mcp_cache(cache_key,payload,expires_at) VALUES (%s,%s::jsonb,now()+(%s * interval '1 second')) ON CONFLICT(cache_key) DO UPDATE SET payload=excluded.payload, expires_at=excluded.expires_at, created_at=now()",
                    (key, json.dumps(payload), ttl_seconds))
        conn.commit()


def try_lease(key, owner, ttl_seconds, best_effort=False):
    """Atomically claim an expiring cross-worker lease. best_effort only for hunting admission."""
    if not enabled():
        return True
    with (best_effort_connection() if best_effort else connection()) as conn, conn.cursor() as cur:
        cur.execute("INSERT INTO mcp_leases(lease_key,owner,expires_at) VALUES (%s,%s,now()+(%s * interval '1 second')) ON CONFLICT(lease_key) DO UPDATE SET owner=excluded.owner, expires_at=excluded.expires_at WHERE mcp_leases.expires_at <= now() OR mcp_leases.owner=excluded.owner RETURNING owner",
                    (key, owner, ttl_seconds))
        acquired = cur.fetchone() is not None
        conn.commit()
        return acquired


def lease_keys_for_owner(prefix, owner):
    """Unexpired lease keys with this prefix held by owner, at most two (callers need exactly one)."""
    if not enabled():
        return []
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT lease_key FROM mcp_leases WHERE owner=%s AND left(lease_key, length(%s))=%s AND expires_at > now() "
                    "ORDER BY lease_key LIMIT 2", (owner, prefix, prefix))
        return [row[0] for row in cur.fetchall()]


def release_lease(key, owner):
    if not enabled():
        return
    with connection() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM mcp_leases WHERE lease_key=%s AND owner=%s", (key, owner))
        conn.commit()


def reserve_write(tenant_scope, tool, operation_key, run_key, max_per_run, dedupe_seconds):
    """Atomically reserve a non-reentrant write and its run budget. No payloads are stored.

    Reserved/unknown outcomes remain charged, even after a worker crash. Expired deduplication
    handles remain in the ledger so a long-lived run cannot regain its spent budget.
    """
    if not enabled():
        raise RuntimeError("Durable write reservations require PostgreSQL")
    operation_id = str(uuid.uuid4())
    with connection() as conn, conn.cursor() as cur:
        # All reservations of this tool/tenant share a short transaction lock. Hash collisions
        # only serialize unrelated callers; PostgreSQL releases the lock on commit/rollback.
        cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"write:{tenant_scope}:{tool}",))
        # A deployment may replace the old lease-based implementation while its 24-hour
        # handles still protect successful or ambiguous submissions. Honor them until expiry.
        if tool == "create_hunt_alert":
            cur.execute("SELECT 1 FROM mcp_leases WHERE lease_key=%s AND expires_at > now()",
                        ("hunt-alert:" + operation_key,))
            if cur.fetchone():
                conn.commit()
                return {"status": "duplicate"}
        cur.execute("""SELECT operation_id FROM mcp_write_operations
                       WHERE tenant_scope=%s AND tool=%s AND operation_key=%s
                         AND status <> 'rejected' AND expires_at > now() LIMIT 1""",
                    (tenant_scope, tool, operation_key))
        if cur.fetchone():
            conn.commit()
            return {"status": "duplicate"}
        cur.execute("""SELECT count(*) FILTER (WHERE status <> 'rejected'), min(created_at)
                       FROM mcp_write_operations WHERE tenant_scope=%s AND tool=%s AND run_key=%s""",
                    (tenant_scope, tool, run_key))
        reserved, first_reservation = cur.fetchone()
        # Preserve budget already spent by a run before this feature was deployed. New calls
        # record steps after reservation, so they must not be counted twice.
        cur.execute("""SELECT count(*) FROM investigation_steps s JOIN investigation_runs r USING (trace_id)
                       WHERE r.tenant_scope=%s AND s.trace_id=%s AND s.tool=%s AND s.status='ok'
                         AND (%s::timestamptz IS NULL OR s.created_at < %s::timestamptz)""",
                    (tenant_scope, run_key, tool, first_reservation, first_reservation))
        legacy = cur.fetchone()[0]
        if reserved + legacy >= max_per_run:
            conn.commit()
            return {"status": "limit"}
        cur.execute("""INSERT INTO mcp_write_operations
                       (operation_id,tenant_scope,tool,operation_key,run_key,status,expires_at)
                       VALUES (%s,%s,%s,%s,%s,'reserved',now()+(%s * interval '1 second'))""",
                    (operation_id, tenant_scope, tool, operation_key, run_key, dedupe_seconds))
        conn.commit()
    return {"status": "reserved", "operation_id": operation_id}


def finish_write(tenant_scope, operation_id, status):
    """Acknowledge a reservation; an uncertain outcome must never become retryable."""
    if status not in ("succeeded", "unknown", "rejected"):
        raise ValueError("Invalid write operation status")
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE mcp_write_operations SET status=%s, updated_at=now()
                       WHERE tenant_scope=%s AND operation_id=%s AND status='reserved'""",
                    (status, tenant_scope, operation_id))
        conn.commit()


def acquire_admission(name, slots, wait_seconds=20, lease_seconds=90):
    """Acquire one process-shared admission slot, waiting only for a bounded period."""
    if not enabled():
        return None
    owner = str(uuid.uuid4())
    deadline = time.monotonic() + wait_seconds
    while True:
        for slot in range(slots):
            key = f"admission:{name}:{slot}"
            if try_lease(key, owner, lease_seconds, best_effort=True):
                return key, owner
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Shared {name} admission limit reached")
        time.sleep(0.25)


def release_admission(lease):
    if lease:
        release_lease(*lease)


def save_checkpoint(tenant_scope, incident_id, state, payload, ttl_days=30, trace_id=None, scenario="default"):
    if state not in ("active", "completed"):
        raise ValueError("state must be active or completed")
    with connection() as conn, conn.cursor() as cur:
        cur.execute("INSERT INTO investigation_checkpoints(tenant_scope,incident_id,state,payload,expires_at,trace_id,scenario) VALUES (%s,%s,%s,%s::jsonb,now()+(%s * interval '1 day'),%s,%s) ON CONFLICT(tenant_scope,incident_id,scenario) DO UPDATE SET state=excluded.state,payload=excluded.payload,updated_at=now(),expires_at=excluded.expires_at,trace_id=excluded.trace_id RETURNING state,updated_at,expires_at",
                    (tenant_scope, incident_id, state, json.dumps(payload), ttl_days, trace_id, scenario))
        row = cur.fetchone()
        conn.commit()
        return {"state": row[0], "updated_at": row[1], "expires_at": row[2]}


def get_checkpoint(tenant_scope, incident_id, scenario="default"):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT state,payload,updated_at,expires_at,trace_id FROM investigation_checkpoints WHERE tenant_scope=%s AND incident_id=%s AND scenario=%s AND expires_at>now()", (tenant_scope, incident_id, scenario))
        row = cur.fetchone()
        conn.commit()
        return None if row is None else {"state": row[0], "payload": row[1], "updated_at": row[2], "expires_at": row[3], "trace_id": row[4]}


ENTITY_WORK_TTL_DAYS = 30


def _orchestration(trace_id):
    """LIKE pattern for every run of one orchestration: run trace IDs are '<otel trace>:<scenario>'."""
    return str(trace_id).split(":", 1)[0].replace("\\", "").replace("%", "").replace("_", "\\_") + ":%"


def entity_work_assign(tenant_scope, incident_id, scenario, items, trace_id, fresh):
    """Register entities for one specialist in the current orchestration. A row from an earlier orchestration is
    adopted; fresh=True reopens it (a new run reassesses), fresh=False keeps its result (a follow-up run). A repeated
    assign within the same orchestration never reopens finished rows. Rows not assigned again stay out of this run."""
    current = _orchestration(trace_id)
    with connection() as conn, conn.cursor() as cur:
        for key, display, priority in items:
            cur.execute("INSERT INTO incident_entity_work(tenant_scope,incident_id,scenario,entity_key,display,priority,assigned_trace,expires_at) "
                        "VALUES (%s,%s,%s,%s,%s,%s,%s,now()+(%s * interval '1 day')) ON CONFLICT (tenant_scope,incident_id,scenario,entity_key) "
                        "DO UPDATE SET "
                        "status=CASE WHEN %s AND incident_entity_work.assigned_trace NOT LIKE %s THEN 'open' ELSE incident_entity_work.status END, "
                        "verdict=CASE WHEN %s AND incident_entity_work.assigned_trace NOT LIKE %s THEN NULL ELSE incident_entity_work.verdict END, "
                        "summary=CASE WHEN %s AND incident_entity_work.assigned_trace NOT LIKE %s THEN NULL ELSE incident_entity_work.summary END, "
                        "priority=CASE WHEN incident_entity_work.assigned_trace LIKE %s THEN LEAST(incident_entity_work.priority, excluded.priority) "
                        "ELSE excluded.priority END, "
                        "display=excluded.display, assigned_trace=excluded.assigned_trace, updated_at=now(), expires_at=excluded.expires_at",
                        (tenant_scope, incident_id, scenario, key, display, priority, trace_id, ENTITY_WORK_TTL_DAYS,
                         fresh, current, fresh, current, fresh, current, current))
        conn.commit()
    return entity_work_counts(tenant_scope, incident_id, trace_id, scenario)


def entity_work_counts(tenant_scope, incident_id, trace_id, scenario=None):
    """Counts per specialist for the orchestration of trace_id only, so stale lists of earlier runs never count."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT scenario, status, count(*) FROM incident_entity_work WHERE tenant_scope=%s AND incident_id=%s "
                    "AND assigned_trace LIKE %s AND (%s::text IS NULL OR scenario=%s) AND expires_at>now() GROUP BY scenario, status",
                    (tenant_scope, incident_id, _orchestration(trace_id), scenario, scenario))
        rows = cur.fetchall()
        conn.commit()
    counts = {}
    for name, status, count in rows:
        counts.setdefault(name, {"open": 0, "done": 0, "not_assessable": 0})[status] = int(count)
    return counts


def entity_work_next(tenant_scope, incident_id, scenario, trace_id, limit):
    """The next open entities of one specialist in this orchestration, highest priority first."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT entity_key, display, priority FROM incident_entity_work WHERE tenant_scope=%s AND incident_id=%s "
                    "AND scenario=%s AND assigned_trace LIKE %s AND status='open' AND expires_at>now() ORDER BY priority, entity_key LIMIT %s",
                    (tenant_scope, incident_id, scenario, _orchestration(trace_id), limit))
        rows = cur.fetchall()
        conn.commit()
    return [{"entity": r[0], "display": r[1], "priority": r[2]} for r in rows]


def entity_work_complete(tenant_scope, incident_id, scenario, results, trace_id):
    """Record per-entity results of one specialist; only entities on its own list in this orchestration change."""
    updated, current = [], _orchestration(trace_id)
    with connection() as conn, conn.cursor() as cur:
        for key, status, verdict, summary in results:
            cur.execute("UPDATE incident_entity_work SET status=%s, verdict=%s, summary=%s, done_trace=%s, updated_at=now() "
                        "WHERE tenant_scope=%s AND incident_id=%s AND scenario=%s AND entity_key=%s AND assigned_trace LIKE %s "
                        "AND expires_at>now() RETURNING entity_key",
                        (status, verdict, summary, trace_id, tenant_scope, incident_id, scenario, key, current))
            if cur.fetchone():
                updated.append(key)
        conn.commit()
    return updated


def entity_work_list(tenant_scope, incident_id, trace_id, scenario=None, limit=200):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT scenario, entity_key, display, priority, status, verdict, summary FROM incident_entity_work "
                    "WHERE tenant_scope=%s AND incident_id=%s AND assigned_trace LIKE %s AND (%s::text IS NULL OR scenario=%s) "
                    "AND expires_at>now() ORDER BY scenario, priority, entity_key LIMIT %s",
                    (tenant_scope, incident_id, _orchestration(trace_id), scenario, scenario, limit))
        rows = cur.fetchall()
        conn.commit()
    return [{"scenario": r[0], "entity": r[1], "display": r[2], "priority": r[3], "status": r[4], "verdict": r[5],
             "summary": r[6]} for r in rows]


def entity_work_previous(tenant_scope, incident_id, trace_id, limit=150):
    """Entities of earlier orchestrations on this incident (for a follow-up run to assign again with fresh=false)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT scenario, display, priority, status FROM incident_entity_work WHERE tenant_scope=%s AND incident_id=%s "
                    "AND assigned_trace NOT LIKE %s AND expires_at>now() ORDER BY updated_at DESC, priority LIMIT %s",
                    (tenant_scope, incident_id, _orchestration(trace_id), limit))
        rows = cur.fetchall()
        conn.commit()
    return [{"specialist": r[0], "entity": r[1], "priority": r[2], "status": r[3]} for r in rows]


def continuation_context(tenant_scope, incident_id, trace_id, since, evidence_tools):
    """Facts for the A2A continuation decision, all within one orchestration (the OTEL trace prefix of trace_id):
    continuation rounds already recorded by the other specialists, the age of the orchestration, and, since `since`
    (the specialist's previous save), its evidence steps (fresh or answered from memory) and all its steps."""
    otel = trace_id.split(":", 1)[0]
    pattern = otel.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + ":%"
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT COALESCE(SUM(CASE WHEN (k.payload->'proposal'->'continuation'->>'round') ~ '^[0-9]+$'
                                                THEN (k.payload->'proposal'->'continuation'->>'round')::int ELSE 0 END), 0)
                       FROM investigation_checkpoints k
                       WHERE k.tenant_scope=%s AND k.incident_id=%s AND k.trace_id LIKE %s AND k.trace_id<>%s""",
                    (tenant_scope, incident_id, pattern, trace_id))
        other_rounds = int(cur.fetchone()[0] or 0)
        cur.execute("""SELECT EXTRACT(EPOCH FROM now()-MIN(started_at))::int FROM investigation_runs
                       WHERE tenant_scope=%s AND trace_id LIKE %s""", (tenant_scope, pattern))
        age = cur.fetchone()[0]
        steps = other_steps = 0
        if since is not None:
            cur.execute("""SELECT count(*) FILTER (WHERE status IN ('ok','reused') AND tool = ANY(%s)),
                                  count(*)
                           FROM investigation_steps WHERE trace_id=%s AND created_at > %s""",
                        (list(evidence_tools), trace_id, since))
            steps, other_steps = (int(v or 0) for v in cur.fetchone())
        conn.commit()
    return {"other_rounds": other_rounds, "orchestration_seconds": int(age or 0), "evidence_steps": steps,
            "steps_since": other_steps}


def prune_expired():
    if not enabled():
        return {"skipped": "postgres_disabled", "rows": {}}
    # This session lock serializes maintenance across workers and Function Apps. Each
    # bounded table batch commits separately, so normal agent writes are blocked briefly.
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_try_advisory_lock(%s)", (_RETENTION_LOCK_ID,))
            acquired = bool(cur.fetchone()[0])
        conn.commit()
        if not acquired:
            return {"skipped": "already_running", "rows": {}}
        try:
            rows = _prune_expired_batches(conn)
            return {"skipped": None, "rows": rows}
        except Exception:
            conn.rollback()
            raise
        finally:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT pg_advisory_unlock(%s)", (_RETENTION_LOCK_ID,))
                    cur.fetchone()
                conn.commit()
            except Exception:
                conn.rollback()


# --- Agent runs and working memory -----------------------------------------------------------------------
# A run is one Foundry response (trace ID). Every tool call is a step. While a run is unfinished, steps keep
# their results until their reuse TTL ends (max 12 h, also after completion, so a delta run on a changed
# incident can reuse them). After that only the ledger (tool, time, status, duration) and the final proposal remain.
RUN_ABANDON_MINUTES = 30        # in_progress without a step for this long -> abandoned
RUN_UNFINISHED_HOURS = 72       # unfinished runs (ledger rows) are deleted after this
RUN_COMPLETED_DAYS = 30         # completed runs (ledger + proposal) are deleted after this
STEP_RESULT_MAX_BYTES = 1_500_000
CLOSED_INCIDENT_DAYS = int(os.getenv("CLOSED_INCIDENT_RETENTION_DAYS", "365"))   # analyst outcomes kept one year
ENTITY_ALERT_DAYS = 365   # entity alert history kept one year
INGESTION_DAYS = 60       # ingestion history kept for baselines
FOOTPRINT_DAYS = int(os.getenv("FOOTPRINT_RETENTION_DAYS", "90"))   # items not seen for 90 days drop out
ENTITY_HISTORY_DAYS = 30        # entity findings are deleted after this
ENTITY_HISTORY_MAX = 20         # newest findings kept per entity
COMMENT_STATE_DAYS = 90         # comment content per incident and agent (delta comments) is deleted after this
HUNT_HISTORY_DAYS = 90          # threat hunt summaries are deleted after this
HUNT_HISTORY_MAX = 60           # newest hunt summaries kept per scenario


def _delete_prune_batch(conn, table, predicate, params=(), order_by="ctid", limit=_PRUNE_BATCH_SIZE):
    """Delete one bounded batch; skipped/locked rows remain eligible next maintenance run."""
    with conn.cursor() as cur:
        cur.execute(
            f"WITH batch AS (SELECT ctid FROM {table} WHERE {predicate} "
            f"ORDER BY {order_by} LIMIT %s FOR UPDATE SKIP LOCKED) "
            f"DELETE FROM {table} AS target USING batch WHERE target.ctid=batch.ctid",
            (*params, limit),
        )
        count = cur.rowcount
    conn.commit()
    return count


def _update_prune_batch(conn, table, predicate, assignment, params=(), order_by="ctid", limit=_PRUNE_BATCH_SIZE):
    """Update one bounded batch; skipped/locked rows remain eligible next maintenance run."""
    with conn.cursor() as cur:
        cur.execute(
            f"WITH batch AS (SELECT ctid FROM {table} WHERE {predicate} "
            f"ORDER BY {order_by} LIMIT %s FOR UPDATE SKIP LOCKED) "
            f"UPDATE {table} AS target SET {assignment} FROM batch WHERE target.ctid=batch.ctid",
            (*params, limit),
        )
        count = cur.rowcount
    conn.commit()
    return count


def _prune_expired_batches(conn):
    """Run small, independently committed retention batches from the jobs maintenance timer."""
    rows = {}
    deletes = (
        ("mcp_cache", "mcp_cache", "expires_at <= now()", (), "expires_at"),
        ("mcp_leases", "mcp_leases", "expires_at <= now()", (), "expires_at"),
        ("mcp_write_operations", "mcp_write_operations", "created_at < now() - interval '90 days'", (), "created_at"),
        ("investigation_checkpoints", "investigation_checkpoints", "expires_at <= now()", (), "expires_at"),
        ("hunt_followups", "hunt_followups", "status IN ('completed','failed') AND created_at < now() - interval '90 days'", (), "created_at"),
        ("hunt_followup_job_state", "job_state", "left(job, length('hunt_followups:'))='hunt_followups:' AND updated_at < now() - interval '90 days'", (), "updated_at"),
        ("long_term_memory", "long_term_memory", "expires_at <= now()", (), "expires_at"),
        ("entity_findings", "entity_findings", "created_at < now() - (%s * interval '1 day')", (ENTITY_HISTORY_DAYS,), "created_at"),
        ("tenant_footprint", "tenant_footprint", "last_seen < now() - (%s * interval '1 day')", (FOOTPRINT_DAYS,), "last_seen"),
        ("ingestion_daily", "ingestion_daily", "day < current_date - %s", (INGESTION_DAYS,), "day"),
        ("entity_alert_daily", "entity_alert_daily", "day < current_date - %s", (ENTITY_ALERT_DAYS,), "day"),
        ("closed_incidents", "closed_incidents", "closed_at < now() - (%s * interval '1 day')", (CLOSED_INCIDENT_DAYS,), "closed_at"),
        ("ingestion_days", "ingestion_days", "day < current_date - %s", (INGESTION_DAYS,), "day"),
        ("incident_comment_state", "incident_comment_state", "updated_at < now() - (%s * interval '1 day')", (COMMENT_STATE_DAYS,), "updated_at"),
        ("hunt_summaries", "hunt_summaries", "created_at < now() - (%s * interval '1 day')", (HUNT_HISTORY_DAYS,), "created_at"),
        ("hunt_campaign_queries", "hunt_campaign_queries", "expires_at <= now()", (), "expires_at"),
        ("exploitable_cve_devices", "exploitable_cve_devices", "observed_at < now() - interval '7 days'", (), "observed_at"),
        ("exploitable_cve_snapshot_state", "exploitable_cve_snapshot_state", "observed_at < now() - interval '7 days'", (), "observed_at"),
        ("incident_entity_work", "incident_entity_work", "expires_at <= now()", (), "expires_at"),
    )
    for name, table, predicate, params, order_by in deletes:
        rows[name] = _delete_prune_batch(conn, table, predicate, params, order_by)

    # Step results expire independently of the run ledger. Smaller payload batches cap
    # WAL and row-lock volume; locked rows are retried on a later timer tick.
    rows["expired_step_results"] = _update_prune_batch(
        conn, "investigation_steps",
        "result IS NOT NULL AND created_at < now() - (ttl_seconds * interval '1 second')",
        "result=NULL, args_digest=NULL", order_by="created_at", limit=_PRUNE_STEP_BATCH_SIZE,
    )
    rows["abandoned_runs"] = _update_prune_batch(
        conn, "investigation_runs",
        "status='in_progress' AND last_step_at < now() - (%s * interval '1 minute')",
        "status='abandoned'", (RUN_ABANDON_MINUTES,), "last_step_at",
        limit=_PRUNE_ABANDONED_RUN_BATCH_SIZE,
    )
    rows["old_unfinished_runs"] = _delete_prune_batch(
        conn, "investigation_runs",
        "status NOT IN ('completed') AND started_at < now() - (%s * interval '1 hour')",
        (RUN_UNFINISHED_HOURS,), "started_at", _PRUNE_RUN_BATCH_SIZE,
    )
    rows["old_completed_runs"] = _delete_prune_batch(
        conn, "investigation_runs",
        "status='completed' AND finished_at < now() - (%s * interval '1 day')",
        (RUN_COMPLETED_DAYS,), "finished_at", _PRUNE_RUN_BATCH_SIZE,
    )
    return rows


def run_touch(tenant_scope, trace_id, agent_name=None, agent_version=None, incident_id=None, scenario="default",
              agent_identity_id=None, segment_gap_seconds=150, segment_max_seconds=300):
    """Create the run on its first tool call (in_progress); link the incident once it is known.

    Also returns the A2A time budget inputs: 'a2a' is true when another agent's run in the same Foundry trace
    started earlier (this run is a specialist called over A2A), and 'segment_seconds' is how long the current
    call of this run has been working. A new segment starts when the previous call finished (saved its
    artifact), after an idle gap, or once the segment is older than the A2A cut (a retry after a cut call), because
    the orchestrator can call the same specialist twice in one trace."""
    otel_prefix = trace_id.split(":", 1)[0] + ":%"
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO investigation_runs(trace_id,tenant_scope,incident_id,status,agent_name,agent_version,scenario,agent_identity_id)
                       VALUES (%s,%s,%s,'in_progress',%s,%s,%s,%s)
                       ON CONFLICT(trace_id) DO UPDATE SET incident_id=COALESCE(investigation_runs.incident_id, excluded.incident_id),
                         status=CASE WHEN investigation_runs.status='abandoned' THEN 'in_progress'
                           -- A continuation call of an A2A specialist reopens its own incomplete run while it works.
                           WHEN investigation_runs.status='incomplete' AND investigation_runs.finished_at IS NOT NULL
                                AND investigation_runs.finished_at > investigation_runs.segment_started_at
                                AND EXISTS (SELECT 1 FROM investigation_checkpoints k
                                            WHERE k.tenant_scope=investigation_runs.tenant_scope AND k.trace_id=investigation_runs.trace_id
                                              AND k.state='active' AND k.payload->'proposal'->'continuation'->>'needed'='true')
                             THEN 'in_progress'
                           ELSE investigation_runs.status END,
                         segment_started_at=CASE
                           WHEN investigation_runs.finished_at IS NOT NULL AND investigation_runs.finished_at > investigation_runs.segment_started_at THEN now()
                           WHEN investigation_runs.last_step_at < now() - (%s * interval '1 second') THEN now()
                           WHEN investigation_runs.segment_started_at < now() - (%s * interval '1 second') THEN now()
                           ELSE investigation_runs.segment_started_at END,
                         last_step_at=now()
                       RETURNING incident_id, status, EXTRACT(EPOCH FROM now() - segment_started_at)::int,
                         EXISTS (SELECT 1 FROM investigation_runs o WHERE o.tenant_scope=%s AND o.trace_id LIKE %s
                                   AND o.trace_id <> %s AND o.started_at < investigation_runs.started_at)""",
                    (trace_id, tenant_scope, incident_id, agent_name, agent_version, scenario, agent_identity_id,
                     int(segment_gap_seconds), int(segment_max_seconds), tenant_scope, otel_prefix, trace_id))
        row = cur.fetchone()
        conn.commit()
        return {"incident_id": row[0], "status": row[1], "segment_seconds": max(0, int(row[2] or 0)), "a2a": bool(row[3])}


def run_started_at(tenant_scope, trace_id):
    """Return the immutable start time used to keep archive paths stable across retries."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT started_at FROM investigation_runs WHERE tenant_scope=%s AND trace_id=%s",
                    (tenant_scope, trace_id))
        row = cur.fetchone()
        conn.commit()
        return row[0] if row else None


def trace_root(tenant_scope, otel_trace_id):
    """Return the earliest agent scenario in a shared Foundry trace for archive grouping."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT scenario, COALESCE(agent_name, scenario), min(started_at)
                       FROM investigation_runs WHERE tenant_scope=%s AND trace_id LIKE %s
                       GROUP BY scenario, agent_name ORDER BY min(started_at), scenario LIMIT 1""",
                    (tenant_scope, otel_trace_id + ":%"))
        row = cur.fetchone()
        conn.commit()
        return {"scenario": row[0], "agent_name": row[1], "started_at": row[2]} if row else None


def find_reusable_step(tenant_scope, incident_id, trace_id, tool, args_hash):
    """Latest successful result of the same call on the same incident that is still within its TTL."""
    with best_effort_connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT s.step_id, s.result, s.created_at, s.trace_id, EXTRACT(EPOCH FROM now()-s.created_at)::int
                       FROM investigation_steps s JOIN investigation_runs r ON r.trace_id = s.trace_id
                       WHERE s.tool=%s AND s.args_hash=%s AND s.status='ok' AND s.result IS NOT NULL
                         AND s.created_at > now() - (s.ttl_seconds * interval '1 second')
                         AND r.tenant_scope=%s AND (r.incident_id=%s OR r.trace_id=%s)
                       ORDER BY s.created_at DESC LIMIT 1""",
                    (tool, args_hash, tenant_scope, incident_id, trace_id))
        row = cur.fetchone()
        conn.commit()
        if row is None:
            return None
        return {"step_id": row[0], "result": row[1], "created_at": row[2], "trace_id": row[3], "age_seconds": row[4]}


def find_recent_step(tenant_scope, trace_id, tool, args_hash, max_age_seconds):
    """Runs without an incident: the latest identical call of any run in this tenant scope, at most max_age_seconds
    old and still within its own TTL. Only coalesces bursts (orchestrator and a manual run on the same user)."""
    with best_effort_connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT s.step_id, s.result, s.created_at, s.trace_id, EXTRACT(EPOCH FROM now()-s.created_at)::int
                       FROM investigation_steps s JOIN investigation_runs r ON r.trace_id = s.trace_id
                       WHERE s.tool=%s AND s.args_hash=%s AND s.status='ok' AND s.result IS NOT NULL
                         AND s.created_at > now() - (LEAST(s.ttl_seconds, %s) * interval '1 second')
                         AND r.tenant_scope=%s
                       ORDER BY (r.trace_id = %s) DESC, s.created_at DESC LIMIT 1""",
                    (tool, args_hash, max_age_seconds, tenant_scope, trace_id))
        row = cur.fetchone()
        conn.commit()
        if row is None:
            return None
        return {"step_id": row[0], "result": row[1], "created_at": row[2], "trace_id": row[3], "age_seconds": row[4]}


def _sanitize_json_nuls(value):
    if isinstance(value, str):
        count = value.count("\x00")
        return value.replace("\x00", "\ufffd"), count
    if isinstance(value, dict):
        clean, count = {}, 0
        for key, item in value.items():
            safe_key, key_count = _sanitize_json_nuls(str(key))
            clean_item, item_count = _sanitize_json_nuls(item)
            clean[safe_key] = clean_item
            count += key_count + item_count
        return clean, count
    if isinstance(value, (list, tuple)):
        clean, count = [], 0
        for item in value:
            safe_item, item_count = _sanitize_json_nuls(item)
            clean.append(safe_item)
            count += item_count
        return clean, count
    return value, 0


def record_step(trace_id, tool, args_hash, args_digest, status, empty, ttl_seconds, result, duration_ms, reused_from=None):
    payload = None
    size = 0
    nul_count = 0
    if result is not None:
        safe_result, nul_count = _sanitize_json_nuls(result)
        payload = json.dumps(safe_result, default=str)
        size = len(payload.encode("utf-8"))
        if size > STEP_RESULT_MAX_BYTES:
            payload = None          # too large to keep; the ledger row still records the call
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO investigation_steps(trace_id,tool,args_hash,args_digest,status,empty,ttl_seconds,result,result_bytes,duration_ms,reused_from,sanitized_null_chars)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s,%s)""",
                    (trace_id, tool, args_hash, args_digest, status, empty, ttl_seconds, payload, size, duration_ms, reused_from, nul_count))
        cur.execute("UPDATE investigation_runs SET step_count=step_count+1, last_step_at=now() WHERE trace_id=%s", (trace_id,))
        conn.commit()


def run_tools_called(trace_id):
    """Tools that returned a usable result (live or reused) in this run."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT DISTINCT tool FROM investigation_steps WHERE trace_id=%s AND status IN ('ok','reused')", (trace_id,))
        rows = cur.fetchall()
        conn.commit()
        return {r[0] for r in rows}


def run_set_force_refresh(trace_id):
    """Mark a run to bypass reusable query results for an explicitly requested fresh pass."""
    if not trace_id:
        return False
    with connection() as conn, conn.cursor() as cur:
        cur.execute("UPDATE investigation_runs SET force_refresh=true WHERE trace_id=%s", (trace_id,))
        changed = cur.rowcount == 1
        conn.commit()
        return changed


def run_force_refresh(trace_id):
    """Read the per-run refresh flag before looking up reusable evidence results."""
    if not trace_id:
        return False
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT force_refresh FROM investigation_runs WHERE trace_id=%s", (trace_id,))
        row = cur.fetchone()
        conn.commit()
        return bool(row and row[0])


def finish_run(tenant_scope, trace_id, incident_id, status, proposal, fingerprint, scenario="default"):
    """Close a run. Step results are not cleared here: they expire with their TTL (max 12 h), so a run on the
    same incident shortly after (e.g. a new alert) still reuses them. completed supersedes older unfinished runs."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE investigation_runs SET status=%s, incident_id=COALESCE(incident_id,%s), proposal=%s::jsonb,
                         incident_fingerprint=%s::jsonb, finished_at=now() WHERE trace_id=%s""",
                    (status, incident_id, json.dumps(proposal), json.dumps(fingerprint) if fingerprint is not None else None, trace_id))
        if status == "completed":
            cur.execute("""UPDATE investigation_runs SET status='superseded', finished_at=COALESCE(finished_at, now())
                           WHERE tenant_scope=%s AND incident_id=%s AND scenario=%s AND trace_id<>%s AND status IN ('incomplete','abandoned')""",
                        (tenant_scope, incident_id, scenario, trace_id))
        conn.commit()


def run_found_already_completed(tenant_scope, incident_id, scenario, since):
    """True when a run of this scenario started at or after 'since' on the incident was closed by an already_completed
    memory read: it is 'superseded' and a completed run of the same scenario finished before it started. The MCP
    decides already_completed from the incident fingerprint (AI comments and the agent's own writes do not count).
    The run must not have investigated (no step besides the memory read and the final save): a run that did real work
    and was superseded by a concurrent completed run still needs its own write-back."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT EXISTS (
                         SELECT 1 FROM investigation_runs r
                         WHERE r.tenant_scope=%s AND r.incident_id=%s AND r.scenario=%s AND r.started_at >= %s
                           AND r.status='superseded'
                           AND NOT EXISTS (SELECT 1 FROM investigation_steps s WHERE s.trace_id=r.trace_id
                                             AND s.tool NOT IN ('get_investigation_memory','save_agent_run_artifact'))
                           AND EXISTS (SELECT 1 FROM investigation_runs c
                                       WHERE c.tenant_scope=r.tenant_scope AND c.incident_id=r.incident_id
                                         AND c.scenario=r.scenario AND c.status='completed' AND c.finished_at <= r.started_at))""",
                    (tenant_scope, str(incident_id), scenario, since))
        row = cur.fetchone()
        conn.commit()
        return bool(row and row[0])


def close_open_run(trace_id, status):
    """Close a run only while it is still open; never relabel a completed, superseded or incomplete run."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE investigation_runs SET status=%s, finished_at=now()
                       WHERE trace_id=%s AND status IN ('in_progress','abandoned')""", (status, trace_id))
        conn.commit()


def mark_run(trace_id, status):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("UPDATE investigation_runs SET status=%s, finished_at=now() WHERE trace_id=%s", (status, trace_id))
        conn.commit()


def latest_completed_run(tenant_scope, incident_id, scenario="default"):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT trace_id, proposal, incident_fingerprint, finished_at, agent_version, step_count FROM investigation_runs
                       WHERE tenant_scope=%s AND incident_id=%s AND scenario=%s AND status='completed' ORDER BY finished_at DESC LIMIT 1""",
                    (tenant_scope, incident_id, scenario))
        row = cur.fetchone()
        conn.commit()
        if row is None:
            return None
        return {"trace_id": row[0], "proposal": row[1], "incident_fingerprint": row[2], "finished_at": row[3],
                "agent_version": row[4], "step_count": row[5]}


def latest_dispatch_run(tenant_scope, incident_id, scenario):
    """Latest persisted orchestrator result, including a run left incomplete by unfinished work."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT status,proposal,finished_at FROM investigation_runs
                       WHERE tenant_scope=%s AND incident_id=%s AND scenario=%s
                         AND status IN ('completed','incomplete') AND proposal IS NOT NULL
                       ORDER BY finished_at DESC LIMIT 1""",
                    (tenant_scope, incident_id, scenario))
        row = cur.fetchone()
        conn.commit()
        if row is None:
            return None
        return {"status": row[0], "proposal": row[1], "finished_at": row[2]}


def unfinished_runs(tenant_scope, incident_id, exclude_trace_id, scenario="default"):
    """Earlier unfinished runs on the incident (newest first), with reusable step counts."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT r.trace_id, r.status, r.started_at, r.last_step_at, r.agent_version, r.step_count,
                              COUNT(s.step_id) FILTER (WHERE s.result IS NOT NULL AND s.status='ok'
                                                       AND s.created_at > now() - (s.ttl_seconds * interval '1 second'))
                       FROM investigation_runs r LEFT JOIN investigation_steps s ON s.trace_id = r.trace_id
                       WHERE r.tenant_scope=%s AND r.incident_id=%s AND r.trace_id<>%s AND r.scenario=%s
                         AND r.status IN ('in_progress','incomplete','abandoned')
                       GROUP BY r.trace_id ORDER BY r.started_at DESC LIMIT 5""",
                    (tenant_scope, incident_id, exclude_trace_id or "", scenario))
        rows = cur.fetchall()
        conn.commit()
        return [{"trace_id": r[0], "status": r[1], "started_at": r[2], "last_step_at": r[3], "agent_version": r[4],
                 "steps": r[5], "reusable_results": r[6]} for r in rows]


# --- Long-term memory ----------------------------------------------------------------------------------------
LTM_TTL_DAYS = 180


def ltm_save(tenant_scope, category, entities, match_keys, statement, evidence, incident_id, author, trace_id):
    """Insert, or confirm an existing entry with the same category and entities (statement kept, evidence added)."""
    entity_key = "|".join(sorted(entities)) or "-"
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO long_term_memory(tenant_scope,category,entity_key,entities,match_keys,statement,evidence,source_incidents,created_by,created_trace_id,expires_at)
                       VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s,now()+(%s * interval '1 day'))
                       ON CONFLICT (tenant_scope,category,entity_key) DO UPDATE SET
                         confirmations = long_term_memory.confirmations + 1, last_confirmed_at = now(),
                         expires_at = now()+(%s * interval '1 day'), status='active',
                         source_incidents = (SELECT ARRAY(SELECT DISTINCT unnest(long_term_memory.source_incidents || excluded.source_incidents) LIMIT 20)),
                         evidence = CASE WHEN jsonb_typeof(long_term_memory.evidence)='array'
                                         THEN (excluded.evidence || long_term_memory.evidence) ELSE excluded.evidence END
                       RETURNING memory_id, confirmations, (xmax = 0)""",
                    (tenant_scope, category, entity_key, sorted(entities), sorted(match_keys), statement, json.dumps([evidence]),
                     [incident_id] if incident_id else [], author, trace_id, LTM_TTL_DAYS, LTM_TTL_DAYS))
        row = cur.fetchone()
        # keep at most the 10 newest evidence items per entry
        cur.execute("UPDATE long_term_memory SET evidence = (SELECT jsonb_agg(e) FROM (SELECT e FROM jsonb_array_elements(evidence) e LIMIT 10) x) WHERE memory_id=%s AND jsonb_array_length(evidence) > 10", (row[0],))
        conn.commit()
        return {"memory_id": str(row[0]), "confirmations": row[1], "created": row[2]}


def ltm_get(tenant_scope, entities, categories, limit):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT memory_id, category, entities, statement, evidence, source_incidents, confirmations, reviewed, created_at, last_confirmed_at, created_by
                       FROM long_term_memory
                       WHERE tenant_scope=%s AND status='active' AND expires_at > now()
                         AND (%s::text[] IS NULL OR match_keys && %s::text[] OR entity_key='-')
                         AND (%s::text[] IS NULL OR category = ANY(%s::text[]))
                       ORDER BY reviewed DESC, (match_keys && COALESCE(%s::text[], '{}')) DESC, confirmations DESC, last_confirmed_at DESC
                       LIMIT %s""",
                    (tenant_scope, entities or None, entities or None, categories or None, categories or None, entities or None, limit))
        rows = cur.fetchall()
        conn.commit()
        return [{"memory_id": str(r[0]), "category": r[1], "entities": r[2], "statement": r[3], "evidence": r[4],
                 "source_incidents": r[5], "confirmations": r[6], "reviewed": r[7], "created_at": r[8],
                 "last_confirmed_at": r[9], "created_by": r[10]} for r in rows]


def entity_save(tenant_scope, entity_key, scenario, run_key, incident_id, verdict, confidence, evidence,
                window_start, window_end, author):
    return entity_save_many(tenant_scope, scenario, run_key, incident_id, author,
                            [(entity_key, verdict, confidence, evidence, window_start, window_end)])[0]


def entity_save_many(tenant_scope, scenario, run_key, incident_id, author, items):
    """Store several entity findings of one run in one transaction: all or none. items are
    (entity_key, verdict, confidence, evidence, window_start, window_end) tuples; returns finding IDs in order."""
    ids = []
    with connection() as conn, conn.cursor() as cur:
        for entity_key, verdict, confidence, evidence, window_start, window_end in items:
            cur.execute("""INSERT INTO entity_findings(tenant_scope,entity_key,scenario,run_key,incident_id,verdict,confidence,evidence,window_start,window_end,created_by)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s) RETURNING finding_id""",
                        (tenant_scope, entity_key, scenario, run_key, incident_id, verdict, confidence, json.dumps(evidence),
                         window_start, window_end, author))
            ids.append(cur.fetchone()[0])
            cur.execute("""DELETE FROM entity_findings WHERE tenant_scope=%s AND entity_key=%s AND finding_id NOT IN
                             (SELECT finding_id FROM entity_findings WHERE tenant_scope=%s AND entity_key=%s ORDER BY created_at DESC LIMIT %s)""",
                        (tenant_scope, entity_key, tenant_scope, entity_key, ENTITY_HISTORY_MAX))
        conn.commit()
    return ids


def entity_findings_run_count(tenant_scope, run_key):
    """Entity findings this run already saved, for the per-run cap (counts findings, not tool calls)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM entity_findings WHERE tenant_scope=%s AND run_key=%s", (tenant_scope, run_key))
        n = cur.fetchone()[0]
        conn.commit()
        return n


def _retry_deadlock(fn):
    """Timers and tool calls write the same tables in parallel (and prune on connect): retry once on a deadlock."""
    import functools, time as _time
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            if "deadlock" not in str(exc).lower():
                raise
            _time.sleep(1.5)
            return fn(*args, **kwargs)
    return wrapper


def ingestion_reset(tenant_scope, source, kinds):
    """Forget fetched days (and their rows) so the next refresh fetches them again (one-time repair)."""
    with connection() as conn, conn.cursor() as cur:
        for kind in kinds:
            if source == "entity_alerts":
                cur.execute("DELETE FROM entity_alert_daily WHERE tenant_scope=%s", (tenant_scope,))
            else:
                cur.execute("DELETE FROM ingestion_daily WHERE tenant_scope=%s AND source=%s AND (action_type = '') = %s",
                            (tenant_scope, source, kind == "table"))
            cur.execute("DELETE FROM ingestion_days WHERE tenant_scope=%s AND source=%s AND kind=%s", (tenant_scope, source, kind))
        conn.commit()


@_retry_deadlock
def footprint_upsert(tenant_scope, rows, source, observed_only=False):
    """rows: dicts with category, name, version, device_type, count, detail. Existing items keep first_seen.
    observed_only: a sighting from an investigation (few devices) only refreshes last_seen and never overwrites the
    tenant-wide count of an inventory refresh."""
    conflict = ("SET last_seen=now()" if observed_only else
                "SET count=excluded.count, detail=COALESCE(excluded.detail, tenant_footprint.detail), source=excluded.source, last_seen=now()")
    with connection() as conn, conn.cursor() as cur:
        for r in rows:
            if observed_only:
                # A sighting of a product the inventory already knows (any version string) only refreshes last_seen.
                cur.execute("UPDATE tenant_footprint SET last_seen=now() WHERE tenant_scope=%s AND category=%s AND name=%s",
                            (tenant_scope, r["category"], r["name"]))
                if cur.rowcount:
                    continue
            cur.execute(f"""INSERT INTO tenant_footprint(tenant_scope,category,name,version,device_type,count,detail,source)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                           ON CONFLICT (tenant_scope,category,name,version,device_type) DO UPDATE {conflict}""",
                        (tenant_scope, r["category"], r["name"], r.get("version") or "", r.get("device_type") or "", r.get("count") or 0,
                         r.get("detail"), source))
        conn.commit()
        return len(rows)


@_retry_deadlock
def footprint_replace_category(tenant_scope, category, rows, source):
    """Replace a current-snapshot category so resolved recommendations do not linger as active findings."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM tenant_footprint WHERE tenant_scope=%s AND category=%s", (tenant_scope, category))
        for r in rows:
            cur.execute("""INSERT INTO tenant_footprint(tenant_scope,category,name,version,device_type,count,detail,source)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                           ON CONFLICT (tenant_scope,category,name,version,device_type) DO UPDATE SET
                             count=excluded.count, detail=excluded.detail, source=excluded.source, last_seen=now()""",
                        (tenant_scope, category, r["name"][:200], (r.get("version") or "")[:100],
                         (r.get("device_type") or "")[:40], r.get("count") or 0, r.get("detail"), source))
        conn.commit()
        return len(rows)


@_retry_deadlock
def footprint_sync_source(tenant_scope, category, rows, source):
    """Make the stored rows of one source query in a category equal to its latest result: items no longer returned
    are removed, returned items are upserted and keep their first_seen (so new_since_days shows newly listed items).
    Used for current-state rankings such as exposure_priority, which several queries feed."""
    keys = [(r["name"][:200], (r.get("version") or "")[:100], (r.get("device_type") or "")[:40]) for r in rows]
    with connection() as conn, conn.cursor() as cur:
        if keys:
            cur.execute("""DELETE FROM tenant_footprint WHERE tenant_scope=%s AND category=%s AND source=%s
                           AND (name, version, device_type) NOT IN (SELECT * FROM unnest(%s::text[], %s::text[], %s::text[]))""",
                        (tenant_scope, category, source, [k[0] for k in keys], [k[1] for k in keys], [k[2] for k in keys]))
        else:
            cur.execute("DELETE FROM tenant_footprint WHERE tenant_scope=%s AND category=%s AND source=%s",
                        (tenant_scope, category, source))
        for (name, version, device_type), r in zip(keys, rows):
            cur.execute("""INSERT INTO tenant_footprint(tenant_scope,category,name,version,device_type,count,detail,source)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                           ON CONFLICT (tenant_scope,category,name,version,device_type) DO UPDATE SET
                             count=excluded.count, detail=excluded.detail, source=excluded.source, last_seen=now()""",
                        (tenant_scope, category, name, version, device_type, r.get("count") or 0, r.get("detail"), source))
        conn.commit()
        return len(rows)


@_retry_deadlock
def ingestion_store(tenant_scope, source, kind, day, rows):
    """Replace one day's history for a source/kind (tables or actions) and mark the day as fetched (a fetched day with
    no row for a table means 0, which makes silence detectable)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM ingestion_daily WHERE tenant_scope=%s AND source=%s AND day=%s AND (action_type = '') = %s",
                    (tenant_scope, source, day, kind == "table"))
        for r in rows:
            cur.execute("""INSERT INTO ingestion_daily(tenant_scope,source,table_name,action_type,day,value,unit) VALUES (%s,%s,%s,%s,%s,%s,%s)
                           ON CONFLICT (tenant_scope,source,table_name,action_type,day) DO UPDATE SET value=excluded.value""",
                        (tenant_scope, source, r["table"][:200], (r.get("action") or "")[:200], day, int(r["value"]), r["unit"]))
        names = sorted({(r["table"] if kind == "table" else f'{r["table"]}:{r.get("action") or ""}')[:200] for r in rows})
        cur.execute("""INSERT INTO ingestion_days(tenant_scope,source,kind,day,tables,row_count) VALUES (%s,%s,%s,%s,%s::jsonb,%s)
                       ON CONFLICT (tenant_scope,source,kind,day) DO UPDATE SET fetched_at=now(), tables=excluded.tables,
                       row_count=excluded.row_count""", (tenant_scope, source, kind, day, json.dumps(names), len(rows)))
        conn.commit()


def ingestion_fetched_days(tenant_scope, source, kind, since_days):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT day FROM ingestion_days WHERE tenant_scope=%s AND source=%s AND kind=%s AND day >= current_date - %s",
                    (tenant_scope, source, kind, int(since_days)))
        days = {r[0] for r in cur.fetchall()}
        conn.commit()
        return days


def ingestion_history(tenant_scope, since_days):
    """History rows plus the fetched days per (source, kind) in the period."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT source, table_name, action_type, day, value, unit FROM ingestion_daily
                       WHERE tenant_scope=%s AND day >= current_date - %s""", (tenant_scope, int(since_days)))
        rows = [{"source": r[0], "table": r[1], "action": r[2], "day": r[3], "value": r[4], "unit": r[5]} for r in cur.fetchall()]
        cur.execute("SELECT source, kind, day FROM ingestion_days WHERE tenant_scope=%s AND day >= current_date - %s", (tenant_scope, int(since_days)))
        fetched = {}
        for src, kind, day in cur.fetchall():
            fetched.setdefault((src, kind), set()).add(day)
        conn.commit()
        return rows, fetched


@_retry_deadlock
def entity_alerts_store(tenant_scope, day, rows):
    """Replace one day of entity alert counts and mark the day as fetched (no row = no alert that day)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM entity_alert_daily WHERE tenant_scope=%s AND day=%s", (tenant_scope, day))
        for r in rows:
            cur.execute("""INSERT INTO entity_alert_daily(tenant_scope,entity_key,kind,day,alerts,high,medium,low,informational,titles,sources,roles)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s::jsonb)
                           ON CONFLICT (tenant_scope,entity_key,day) DO UPDATE SET alerts=excluded.alerts, high=excluded.high,
                             medium=excluded.medium, low=excluded.low, informational=excluded.informational,
                             titles=excluded.titles, sources=excluded.sources, roles=excluded.roles""",
                        (tenant_scope, r["key"][:300], r["kind"][:20], day, int(r["alerts"]), int(r.get("high") or 0),
                         int(r.get("medium") or 0), int(r.get("low") or 0), int(r.get("informational") or 0),
                         json.dumps(r.get("titles") or []), json.dumps(r.get("sources") or []), json.dumps(r.get("roles") or [])))
        kinds = sorted({str(r.get("kind") or "")[:20] for r in rows} - {""})
        cur.execute("""INSERT INTO ingestion_days(tenant_scope,source,kind,day,tables,row_count) VALUES (%s,'entity_alerts','day',%s,%s::jsonb,%s)
                       ON CONFLICT (tenant_scope,source,kind,day) DO UPDATE SET fetched_at=now(), tables=excluded.tables,
                       row_count=excluded.row_count""", (tenant_scope, day, json.dumps(["AlertEvidence:" + k for k in kinds]), len(rows)))
        conn.commit()


def entity_alert_rollup(tenant_scope, keys=None):
    """Per entity: alerts in 7 / 30 / 365 days, days with alerts in 30 days, high-severity alerts, first and last alert
    day and recent titles. keys=None returns every entity with alerts in the history."""
    clause, params = ("AND entity_key = ANY(%s)", [list(keys)]) if keys else ("", [])
    with connection() as conn, conn.cursor() as cur:
        cur.execute(f"""SELECT entity_key, kind, sum(alerts), coalesce(sum(alerts) FILTER (WHERE day >= current_date - 7), 0),
                               coalesce(sum(alerts) FILTER (WHERE day >= current_date - 30), 0),
                               count(*) FILTER (WHERE day >= current_date - 30), coalesce(sum(high) FILTER (WHERE day >= current_date - 30), 0),
                               min(day), max(day), (array_agg(titles ORDER BY day DESC))[1:3], (array_agg(sources ORDER BY day DESC))[1:2],
                               coalesce(sum(medium) FILTER (WHERE day >= current_date - 30), 0), coalesce(sum(low) FILTER (WHERE day >= current_date - 30), 0),
                               coalesce(sum(informational) FILTER (WHERE day >= current_date - 30), 0)
                        FROM entity_alert_daily WHERE tenant_scope=%s {clause} GROUP BY entity_key, kind""", (tenant_scope, *params))
        out = []
        for r in cur.fetchall():
            titles, sources = [], []
            for arr in r[9] or []:
                for t in arr or []:
                    if t not in titles:
                        titles.append(t)
            for arr in r[10] or []:
                for t in arr or []:
                    if t not in sources:
                        sources.append(t)
            out.append({"entity": r[0], "kind": r[1], "alerts_365d": int(r[2]), "alerts_7d": int(r[3]), "alerts_30d": int(r[4]),
                        "days_with_alerts_30d": int(r[5]), "high_30d": int(r[6]), "medium_30d": int(r[11]), "low_30d": int(r[12]),
                        "informational_30d": int(r[13]), "first_alert_day": r[7], "last_alert_day": r[8],
                        "recent_titles": titles[:5], "detection_sources": sources[:4]})
        conn.commit()
        return out


def job_get(tenant_scope, job):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT value FROM job_state WHERE tenant_scope=%s AND job=%s", (tenant_scope, job))
        row = cur.fetchone()
        conn.commit()
        return row[0] if row else None


def job_set(tenant_scope, job, value):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO job_state(tenant_scope,job,value) VALUES (%s,%s,%s)
                       ON CONFLICT (tenant_scope,job) DO UPDATE SET value=excluded.value, updated_at=now()""", (tenant_scope, job, value))
        conn.commit()


def hunter_auto_start_block_reason(tenant_scope, cooldown_minutes=60, exclude_trace_id=None):
    """Return why a new automatic hunter run must wait; manual Foundry runs are unaffected."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT
                       bool_or(status='in_progress' AND last_step_at >= now() - interval '30 minutes'),
                       max(started_at)
                       FROM investigation_runs
                       WHERE tenant_scope=%s AND (scenario IN ('ps-hunter','ps-hunter-general','ps-hunter-user','ps-hunter-apps','ps-hunter-email','ps-hunter-threat-intel',
                                                               'ps-hunter-containers','ps-hunter-ai-agents','ps-hunter-secrets','ps-hunting-orchestrator','ps-threat-hunter')
                                                    OR agent_name IN ('ps-hunter','ps-hunter-general','ps-hunter-user','ps-hunter-apps','ps-hunter-email','ps-hunter-threat-intel',
                                                                      'ps-hunter-containers','ps-hunter-ai-agents','ps-hunter-secrets','ps-hunting-orchestrator','ps-threat-hunter'))
                         AND trace_id<>%s""",
                    (tenant_scope, exclude_trace_id or ""))
        active, latest_started = cur.fetchone()
        conn.commit()
    if active:
        return "active_run"
    if latest_started and datetime.now(timezone.utc) - latest_started < timedelta(minutes=max(1, int(cooldown_minutes))):
        return "recent_run"
    return None


def hunt_followup_peek(tenant_scope, followup_id):
    """Read a queued follow-up's response ID so resuming it is not blocked as a second start."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT response_id,status FROM hunt_followups WHERE tenant_scope=%s AND followup_id=%s",
                    (tenant_scope, int(followup_id)))
        row = cur.fetchone()
        conn.commit()
    return {"response_id": row[0], "status": row[1]} if row else None


def discovery_heartbeat(tenant_scope, stale_after_days=30):
    """Touch the jobs-app heartbeat and begin a fresh warm-up after first start or a long outage."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT state,reason,generation,heartbeat_at,started_at,core_inventory_at,core_queries_ok,core_queries_total,active_schema_tables,cached_schema_tables,schema_target,last_error,ready_at FROM tenant_discovery_state WHERE tenant_scope=%s FOR UPDATE",
                    (tenant_scope,))
        row = cur.fetchone()
        now = datetime.now(timezone.utc)
        if row is None:
            cur.execute("""INSERT INTO tenant_discovery_state(tenant_scope,state,reason,generation,heartbeat_at,started_at)
                           VALUES (%s,'warming','first_start',1,%s,%s)""", (tenant_scope, now, now))
            generation, reason = 1, "first_start"
        else:
            (state, reason, generation, heartbeat_at, started_at, core_inventory_at, core_ok, core_total,
             active_tables, cached_tables, schema_target, last_error, ready_at) = row
            stale = heartbeat_at is None or now - heartbeat_at > timedelta(days=int(stale_after_days))
            if stale:
                generation += 1
                reason = "heartbeat_gap" if heartbeat_at else "first_start"
                cur.execute("""UPDATE tenant_discovery_state SET state='warming',reason=%s,generation=%s,heartbeat_at=%s,
                               started_at=%s,core_inventory_at=NULL,core_queries_ok=0,core_queries_total=0,
                               active_schema_tables=0,cached_schema_tables=0,schema_target=0,last_error=NULL,
                               ready_at=NULL,updated_at=now() WHERE tenant_scope=%s""",
                            (reason, generation, now, now, tenant_scope))
            else:
                cur.execute("UPDATE tenant_discovery_state SET heartbeat_at=%s,updated_at=now() WHERE tenant_scope=%s",
                            (now, tenant_scope))
        conn.commit()
    return discovery_status(tenant_scope, stale_after_days)


def discovery_status(tenant_scope, stale_after_days=None):
    """Read the tenant's warm-up gate. Missing or stale heartbeat state is never considered ready."""
    if stale_after_days is None:
        stale_after_days = max(1, int(os.getenv("DISCOVERY_STALE_AFTER_DAYS", "30")))
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT state,reason,generation,heartbeat_at,started_at,core_inventory_at,core_queries_ok,core_queries_total,active_schema_tables,cached_schema_tables,schema_target,last_error,ready_at FROM tenant_discovery_state WHERE tenant_scope=%s",
                    (tenant_scope,))
        row = cur.fetchone()
        conn.commit()
    if row is None:
        return {"state": "warming", "ready": False, "reason": "first_start", "generation": 0,
                "core_inventory_ready": False, "core_inventory_at": None,
                "active_schema_tables": 0, "cached_schema_tables": 0,
                "schema_target": 0, "last_error": None, "heartbeat_at": None, "ready_at": None}
    (state, reason, generation, heartbeat_at, started_at, core_inventory_at, core_ok, core_total,
     active_tables, cached_tables, schema_target, last_error, ready_at) = row
    stale = heartbeat_at is None or datetime.now(timezone.utc) - heartbeat_at > timedelta(days=int(stale_after_days))
    if stale:
        state, reason = "warming", "heartbeat_gap"
        core_inventory_at, core_ok, core_total = None, 0, 0
        active_tables, cached_tables, schema_target, last_error, ready_at = 0, 0, 0, None, None
    return {"state": state, "ready": state == "ready" and not stale, "reason": reason, "generation": generation,
            "started_at": started_at, "heartbeat_at": heartbeat_at, "core_inventory_ready": core_inventory_at is not None,
            "core_inventory_at": core_inventory_at, "core_queries_ok": core_ok, "core_queries_total": core_total,
            "active_schema_tables": active_tables, "cached_schema_tables": cached_tables, "schema_target": schema_target,
            "last_error": last_error, "ready_at": ready_at}


def discovery_progress(tenant_scope, *, core_inventory_at=None, core_queries_ok=0, core_queries_total=0,
                       active_schema_tables=0, cached_schema_tables=0, schema_target=0, last_error=None, ready=False):
    """Persist bounded warm-up progress and atomically open or keep closed the autonomous-run gate."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE tenant_discovery_state SET state=%s,core_inventory_at=COALESCE(%s,core_inventory_at),
                       core_queries_ok=%s,core_queries_total=%s,active_schema_tables=%s,cached_schema_tables=%s,
                       schema_target=%s,last_error=%s,ready_at=CASE WHEN %s THEN COALESCE(ready_at,now()) ELSE NULL END,
                       updated_at=now() WHERE tenant_scope=%s""",
                    ("ready" if ready else "warming", core_inventory_at, int(core_queries_ok), int(core_queries_total),
                     int(active_schema_tables), int(cached_schema_tables), int(schema_target),
                     str(last_error)[:500] if last_error else None, bool(ready), tenant_scope))
        conn.commit()
    return discovery_status(tenant_scope)


def hunt_save(tenant_scope, scenario, run_key, status, traffic_light, window_days, summary, author):
    """One summary per hunt run (a second save in the same run replaces the first); keeps the newest HUNT_HISTORY_MAX."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO hunt_summaries(tenant_scope,scenario,run_key,status,traffic_light,window_days,summary,created_by)
                       VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb,%s)
                       ON CONFLICT (tenant_scope,run_key) DO UPDATE SET status=excluded.status, traffic_light=excluded.traffic_light,
                         window_days=excluded.window_days, summary=excluded.summary, created_at=now()
                       RETURNING hunt_id, (xmax = 0)""",
                    (tenant_scope, scenario, run_key, status, traffic_light, window_days, json.dumps(summary), author))
        hunt_id, created = cur.fetchone()
        cur.execute("""DELETE FROM hunt_summaries WHERE tenant_scope=%s AND scenario=%s AND hunt_id NOT IN
                         (SELECT hunt_id FROM hunt_summaries WHERE tenant_scope=%s AND scenario=%s ORDER BY created_at DESC LIMIT %s)""",
                    (tenant_scope, scenario, tenant_scope, scenario, HUNT_HISTORY_MAX))
        conn.commit()
        return {"hunt_id": hunt_id, "created": bool(created)}


def exploitable_cve_snapshot_replace(tenant_scope, device_type, rows, observed_at, trace_id=None):
    """Atomically replace one device type's current top-100 CVE cohort after a complete query."""
    if device_type not in ("Server", "Workstation"):
        raise ValueError("device_type must be Server or Workstation")
    if not isinstance(observed_at, datetime) or observed_at.tzinfo is None:
        raise ValueError("observed_at must be timezone-aware")
    if not isinstance(rows, list) or len(rows) > 100:
        raise ValueError("rows must contain at most 100 devices")
    normalized, seen = [], set()
    fields = ("OSPlatform", "ExposureLevel", "IsInternetFacing", "PublicIP", "LastDeviceEvent",
              "LoggedOnUserCount", "LoggedOnUsers", "ExploitableCveCount", "MaxCvss", "Severities",
              "DeviceAlertCount", "TotalUserAlertCount", "MaxUserAlertCount", "ExploitableCves",
              "VulnerableSoftware")
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("each snapshot row must be an object")
        device_id = row.get("DeviceId")
        device_name = row.get("DeviceName")
        row_device_type = row.get("DeviceType")
        risk_score = row.get("RiskScore")
        if (not isinstance(device_id, str) or not device_id.strip() or len(device_id) > 256
                or not isinstance(device_name, str) or not device_name.strip() or len(device_name) > 255
                or not isinstance(row_device_type, str) or row_device_type.casefold() != device_type.casefold()
                or isinstance(risk_score, bool) or not isinstance(risk_score, int)):
            raise ValueError("snapshot row is missing a valid device ID, name, device type, or risk score")
        key = device_id.strip().casefold()
        if key in seen:
            raise ValueError("snapshot contains duplicate device IDs")
        seen.add(key)
        details = {field: row.get(field) for field in fields if field in row}
        if len(json.dumps(details, ensure_ascii=False, default=str)) > 12000:
            raise ValueError("snapshot device details exceed the storage limit")
        normalized.append((device_id.strip(), device_name.strip(), device_type, risk_score,
                           json.dumps(details, ensure_ascii=False, default=str), observed_at))

    with connection() as conn, conn.cursor() as cur:
        # Serialize replacements per tenant, and reject a slower older run that completed after a newer snapshot.
        lock_key = f"exploitable-cve-snapshot:{tenant_scope}:{device_type}"
        cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s)::bigint)", (lock_key,))
        cur.execute("SELECT observed_at FROM exploitable_cve_snapshot_state WHERE tenant_scope=%s AND device_type=%s FOR UPDATE",
                    (tenant_scope, device_type))
        current = cur.fetchone()
        if current and current[0] >= observed_at:
            conn.commit()
            return {"updated": False, "asset_count": None, "observed_at": current[0], "reason": "newer_snapshot_exists"}
        cur.execute("DELETE FROM exploitable_cve_devices WHERE tenant_scope=%s AND device_type=%s", (tenant_scope, device_type))
        for device_id, device_name, row_device_type, risk_score, details, timestamp in normalized:
            cur.execute("""INSERT INTO exploitable_cve_devices
                           (tenant_scope,device_id,device_name,device_type,risk_score,details,observed_at)
                           VALUES (%s,%s,%s,%s,%s,%s::jsonb,%s)""",
                        (tenant_scope, device_id, device_name, row_device_type, risk_score, details, timestamp))
        cur.execute("""INSERT INTO exploitable_cve_snapshot_state
                       (tenant_scope,source_query,device_type,observed_at,asset_count,trace_id)
                       VALUES (%s,'exposure_exploitable_cves',%s,%s,%s,%s)
                       ON CONFLICT (tenant_scope,device_type) DO UPDATE SET source_query=excluded.source_query,
                         device_type=excluded.device_type,observed_at=excluded.observed_at,
                         asset_count=excluded.asset_count,trace_id=excluded.trace_id""",
                    (tenant_scope, device_type, observed_at, len(normalized), trace_id))
        conn.commit()
    return {"updated": True, "asset_count": len(normalized), "observed_at": observed_at}


def exploitable_cve_snapshot_get(tenant_scope, device_type="Server", device_names=None, limit=20):
    if device_type not in ("Server", "Workstation"):
        raise ValueError("device_type must be Server or Workstation")
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT source_query,device_type,observed_at,asset_count FROM exploitable_cve_snapshot_state
                       WHERE tenant_scope=%s AND device_type=%s""", (tenant_scope, device_type))
        state = cur.fetchone()
        if not state:
            conn.commit()
            return {"available": False, "source_query": None, "device_type": device_type, "observed_at": None,
                    "asset_count": 0, "returned_count": 0, "assets": [],
                    "note": "No successful CVE finder snapshot has been stored yet."}
        if device_names:
            cur.execute("""SELECT device_id,device_name,device_type,risk_score,details,observed_at
                           FROM exploitable_cve_devices WHERE tenant_scope=%s AND device_type=%s AND lower(device_name)=ANY(%s)
                           ORDER BY risk_score DESC,device_name LIMIT %s""",
                        (tenant_scope, device_type, [name.casefold() for name in device_names], int(limit)))
        else:
            cur.execute("""SELECT device_id,device_name,device_type,risk_score,details,observed_at
                           FROM exploitable_cve_devices WHERE tenant_scope=%s AND device_type=%s
                           ORDER BY risk_score DESC,device_name LIMIT %s""", (tenant_scope, device_type, int(limit)))
        rows = cur.fetchall()
        conn.commit()
    assets = [{"device_id": row[0], "device_name": row[1], "device_type": row[2], "risk_score": row[3],
               "details": row[4], "observed_at": row[5]} for row in rows]
    age_hours = max(0, round((datetime.now(timezone.utc) - state[2]).total_seconds() / 3600, 1))
    return {"available": True, "source_query": state[0], "device_type": state[1], "observed_at": state[2],
            "age_hours": age_hours, "stale": age_hours > 36, "stale_after_hours": 36,
            "asset_count": state[3], "returned_count": len(assets), "assets": assets,
            "note": f"Current top-100 {device_type} cohort from the latest complete successful query. Use as prioritization context; verify with fresh Defender evidence before treating as a finding."}


def hunt_history(tenant_scope, days, limit):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT hunt_id, scenario, status, traffic_light, window_days, summary, created_by, created_at
                       FROM hunt_summaries WHERE tenant_scope=%s AND created_at >= now() - (%s * interval '1 day')
                       ORDER BY created_at DESC LIMIT %s""", (tenant_scope, int(days), int(limit)))
        rows = cur.fetchall()
        conn.commit()
        return [{"hunt_id": r[0], "scenario": r[1], "status": r[2], "traffic_light": r[3], "window_days": r[4], "summary": r[5],
                 "created_by": r[6], "created_at": r[7]} for r in rows]


def hunt_campaign_query_save(tenant_scope, campaign_id, fingerprint, query, hypothesis, tables, state,
                             result_summary, trace_id, author, expires_at):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO hunt_campaign_queries
                       (tenant_scope,campaign_id,query_fingerprint,query_text,hypothesis,tables,state,result_summary,trace_id,created_by,expires_at)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                       ON CONFLICT (tenant_scope,campaign_id,query_fingerprint) DO UPDATE SET
                         query_text=excluded.query_text,hypothesis=excluded.hypothesis,tables=excluded.tables,
                         state=CASE
                           WHEN excluded.state='proposed' AND hunt_campaign_queries.state<>'proposed' THEN hunt_campaign_queries.state
                           WHEN excluded.state='validated' AND hunt_campaign_queries.state IN ('executed','failed','rejected') THEN hunt_campaign_queries.state
                           ELSE excluded.state END,
                         result_summary=COALESCE(excluded.result_summary,hunt_campaign_queries.result_summary),last_seen_at=now(),
                         trace_id=excluded.trace_id,created_by=excluded.created_by,expires_at=excluded.expires_at""",
                    (tenant_scope,campaign_id,fingerprint,query,hypothesis,tables,state,result_summary,trace_id,author,expires_at))
        cur.execute("""DELETE FROM hunt_campaign_queries WHERE tenant_scope=%s AND campaign_id=%s AND query_fingerprint NOT IN
                         (SELECT query_fingerprint FROM hunt_campaign_queries WHERE tenant_scope=%s AND campaign_id=%s
                          ORDER BY last_seen_at DESC LIMIT 200)""", (tenant_scope,campaign_id,tenant_scope,campaign_id))
        conn.commit()
    return {"saved": True, "query_fingerprint": fingerprint, "state": state}


def hunt_campaign_queries(tenant_scope, campaign_id, limit=30, expires_at=None):
    with connection() as conn, conn.cursor() as cur:
        if expires_at is not None:
            cur.execute("UPDATE hunt_campaign_queries SET expires_at=GREATEST(expires_at,%s) WHERE tenant_scope=%s AND campaign_id=%s",
                        (expires_at, tenant_scope, campaign_id))
        cur.execute("""SELECT query_fingerprint,query_text,hypothesis,tables,state,result_summary,first_seen_at,last_seen_at
                       FROM hunt_campaign_queries WHERE tenant_scope=%s AND campaign_id=%s
                       ORDER BY last_seen_at DESC LIMIT %s""", (tenant_scope,campaign_id,int(limit)))
        rows = cur.fetchall()
        conn.commit()
        return [{"fingerprint": r[0], "query": r[1], "hypothesis": r[2], "tables": r[3], "state": r[4],
                 "result_summary": r[5], "first_seen_at": r[6], "last_seen_at": r[7]} for r in rows]


def hunt_followup_enqueue(tenant_scope, run_key, scenario, request, author, delay_hours):
    """Idempotently persist one scheduled follow-up per originating agent run."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO hunt_followups(tenant_scope,source_run_key,scenario,request,scheduled_at,created_by)
                       VALUES (%s,%s,%s,%s::jsonb,now()+(%s * interval '1 hour'),%s)
                       ON CONFLICT (tenant_scope,source_run_key) DO NOTHING
                       RETURNING followup_id,status,scheduled_at""",
                    (tenant_scope, run_key, scenario, json.dumps(request), int(delay_hours), author))
        row = cur.fetchone()
        created = row is not None
        if row is None:
            cur.execute("SELECT followup_id,status,scheduled_at FROM hunt_followups WHERE tenant_scope=%s AND source_run_key=%s",
                        (tenant_scope, run_key))
            row = cur.fetchone()
        conn.commit()
        if not row:
            raise RuntimeError("hunt follow-up queue write could not be read back")
        return {"followup_id": row[0], "status": row[1], "scheduled_at": row[2], "created": created}


def hunt_followups_dispatch_due(tenant_scope, limit=10):
    """Move due/recoverable rows to queued atomically; queue delivery can safely be repeated."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE hunt_followups SET status='failed',last_status='worker_timeout',completed_at=now(),updated_at=now()
                       WHERE tenant_scope=%s AND status='running' AND response_id IS NULL AND attempt_count>=3
                         AND updated_at<now()-interval '1 hour'""", (tenant_scope,))
        cur.execute("""WITH due AS (
                         SELECT followup_id FROM hunt_followups
                         WHERE tenant_scope=%s AND (
                           (status='pending' AND scheduled_at<=now()) OR
                           (status='queued' AND updated_at<now()-interval '10 minutes') OR
                           (status='running' AND updated_at<now()-interval '1 hour' AND (response_id IS NOT NULL OR attempt_count<3)))
                         ORDER BY scheduled_at,followup_id LIMIT %s FOR UPDATE SKIP LOCKED
                       )
                       UPDATE hunt_followups q SET status='queued',updated_at=now()
                       FROM due WHERE q.followup_id=due.followup_id
                       RETURNING q.followup_id,q.request,q.attempt_count,q.response_id""", (tenant_scope, int(limit)))
        rows = cur.fetchall()
        conn.commit()
        return [{"followup_id": r[0], "request": r[1], "attempt_count": r[2], "response_id": r[3]} for r in rows]


def hunt_followup_dispatch_failed(tenant_scope, followup_id):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE hunt_followups SET status='pending',scheduled_at=now()+interval '5 minutes',updated_at=now()
                       WHERE tenant_scope=%s AND followup_id=%s AND status='queued'""", (tenant_scope, int(followup_id)))
        conn.commit()


def hunt_followup_defer(tenant_scope, followup_id, delay_seconds, expected_status=None):
    statuses = (expected_status,) if expected_status else ("queued", "running")
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE hunt_followups SET status='pending',scheduled_at=now()+(%s * interval '1 second'),updated_at=now()
                       WHERE tenant_scope=%s AND followup_id=%s AND status=ANY(%s)""",
                    (max(60, int(delay_seconds)), tenant_scope, int(followup_id), list(statuses)))
        conn.commit()


def hunt_followup_claim(tenant_scope, followup_id, daily_limit=4):
    """Claim a queued follow-up and reserve daily budget only when starting a new Responses run."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE hunt_followups SET status='running',
                       started_at=COALESCE(started_at,now()),updated_at=now()
                       WHERE tenant_scope=%s AND followup_id=%s AND status='queued'
                       RETURNING request,response_id,attempt_count,scenario""", (tenant_scope, int(followup_id)))
        row = cur.fetchone()
        if not row:
            conn.commit()
            return None
        request, response_id, attempts, scenario = row
        if not response_id:
            job = "hunt_followups:" + datetime.now(timezone.utc).strftime("%Y-%m-%d")
            cur.execute("INSERT INTO job_state(tenant_scope,job,value) VALUES (%s,%s,'0') ON CONFLICT DO NOTHING", (tenant_scope, job))
            cur.execute("SELECT value FROM job_state WHERE tenant_scope=%s AND job=%s FOR UPDATE", (tenant_scope, job))
            used = int((cur.fetchone() or ["0"])[0] or 0)
            if used >= max(1, int(daily_limit)):
                cur.execute("""UPDATE hunt_followups SET status='pending',scheduled_at=now()+interval '1 hour',updated_at=now()
                               WHERE tenant_scope=%s AND followup_id=%s""", (tenant_scope, int(followup_id)))
                conn.commit()
                return {"deferred": True, "attempt_count": attempts}
            cur.execute("UPDATE job_state SET value=%s,updated_at=now() WHERE tenant_scope=%s AND job=%s",
                        (str(used + 1), tenant_scope, job))
            cur.execute("UPDATE hunt_followups SET attempt_count=attempt_count+1 WHERE tenant_scope=%s AND followup_id=%s RETURNING attempt_count",
                        (tenant_scope, int(followup_id)))
            attempts = cur.fetchone()[0]
        conn.commit()
        return {"deferred": False, "request": request, "response_id": response_id,
                "attempt_count": attempts, "scenario": scenario}


def hunt_followup_store_response(tenant_scope, followup_id, response_id):
    if not response_id:
        return
    with connection() as conn, conn.cursor() as cur:
        cur.execute("UPDATE hunt_followups SET response_id=%s,updated_at=now() WHERE tenant_scope=%s AND followup_id=%s AND status='running'",
                    (str(response_id)[:200], tenant_scope, int(followup_id)))
        conn.commit()


def hunt_followup_result(tenant_scope, followup_id, status, response_id=None, error_code=None):
    """Complete, resume, or bounded-retry a Responses run. Only safe status/error codes are stored."""
    if status == "completed":
        state, delay, response_id = "completed", 0, response_id
    elif status in ("queued", "in_progress") and response_id:
        state, delay = "pending", 900
    else:
        with connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT attempt_count,response_id FROM hunt_followups WHERE tenant_scope=%s AND followup_id=%s", (tenant_scope, int(followup_id)))
            row = cur.fetchone()
            attempts = int(row[0]) if row else 3
            stored_response_id = row[1] if row else None
            if status == "dispatch_error" and stored_response_id:
                state, delay, response_id = "pending", 900, stored_response_id
            else:
                state = "pending" if attempts < 3 else "failed"
                delay = min(3600, 300 * (2 ** max(0, attempts - 1))) if state == "pending" else 0
                response_id = None
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE hunt_followups SET status=%s,response_id=%s,last_status=%s,error_code=%s,
                       scheduled_at=CASE WHEN %s='pending' THEN now()+(%s * interval '1 second') ELSE scheduled_at END,
                       completed_at=CASE WHEN %s IN ('completed','failed') THEN now() ELSE completed_at END,updated_at=now()
                       WHERE tenant_scope=%s AND followup_id=%s""",
                    (state, response_id, str(status)[:40], str(error_code)[:80] if error_code else None,
                     state, delay, state, tenant_scope, int(followup_id)))
        conn.commit()
    return {"status": state, "retry_seconds": delay}


def comment_state_get(tenant_scope, incident_id, scenario):
    """Cumulative content this agent already wrote to the incident (verdict, evidence, actions, exposure), or None."""
    if not enabled():
        return None
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT content,comments,trace_id,updated_at FROM incident_comment_state WHERE tenant_scope=%s AND incident_id=%s AND scenario=%s",
                    (tenant_scope, incident_id, scenario))
        row = cur.fetchone()
        conn.commit()
        return None if row is None else {"content": row[0], "comments": row[1], "trace_id": row[2], "updated_at": row[3]}


def comment_state_put(tenant_scope, incident_id, scenario, content, trace_id):
    if not enabled():
        return
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO incident_comment_state(tenant_scope,incident_id,scenario,content,trace_id) VALUES (%s,%s,%s,%s::jsonb,%s)
                       ON CONFLICT (tenant_scope,incident_id,scenario) DO UPDATE SET content=excluded.content, trace_id=excluded.trace_id,
                       comments=incident_comment_state.comments+1, updated_at=now()""",
                    (tenant_scope, incident_id, scenario, json.dumps(content), trace_id))
        conn.commit()


def latest_ai_verdict(tenant_scope, incident_id):
    """Most recent completed agent proposal for the incident (orchestrator preferred)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT agent_name, proposal FROM investigation_runs WHERE tenant_scope=%s AND incident_id=%s AND status='completed'
                       AND proposal IS NOT NULL ORDER BY (scenario LIKE '%%orchestrator%%') DESC, finished_at DESC LIMIT 1""",
                    (tenant_scope, incident_id))
        row = cur.fetchone()
        conn.commit()
        return {"agent": row[0], "proposal": row[1]} if row else None


@_retry_deadlock
def closed_upsert(tenant_scope, r):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO closed_incidents(tenant_scope,incident_id,title,severity,classification,determination,created_at,closed_at,
                         alert_titles,service_sources,detection_sources,techniques,entities,closing_comments,resolve_comment,ai_verdict,ai_confidence,ai_agent,agreement)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s::jsonb,%s::jsonb,%s::jsonb,%s::jsonb,%s,%s,%s,%s,%s)
                       ON CONFLICT (tenant_scope,incident_id) DO UPDATE SET title=excluded.title, severity=excluded.severity,
                         classification=excluded.classification, determination=excluded.determination, closed_at=excluded.closed_at,
                         alert_titles=excluded.alert_titles, service_sources=excluded.service_sources, detection_sources=excluded.detection_sources,
                         techniques=excluded.techniques, entities=excluded.entities, closing_comments=excluded.closing_comments,
                         resolve_comment=excluded.resolve_comment,
                         ai_verdict=excluded.ai_verdict, ai_confidence=excluded.ai_confidence, ai_agent=excluded.ai_agent,
                         agreement=excluded.agreement, fetched_at=now()""",
                    (tenant_scope, r["incident_id"], r.get("title"), r.get("severity"), r.get("classification"), r.get("determination"),
                     r.get("created_at"), r.get("closed_at"), json.dumps(r.get("alert_titles", [])), json.dumps(r.get("service_sources", [])),
                     json.dumps(r.get("detection_sources", [])), json.dumps(r.get("techniques", [])), json.dumps(r.get("entities", [])),
                     json.dumps(r.get("closing_comments", [])), r.get("resolve_comment"), r.get("ai_verdict"), r.get("ai_confidence"),
                     r.get("ai_agent"), r.get("agreement")))
        conn.commit()


def closed_search(tenant_scope, titles, entities, days, limit):
    """Closed incidents sharing an alert title or an entity key, newest first, plus per-title outcome statistics."""
    cols = ("incident_id,title,severity,classification,determination,created_at,closed_at,alert_titles,service_sources,detection_sources,"
            "techniques,entities,closing_comments,resolve_comment,ai_verdict,ai_confidence,ai_agent,agreement")
    with connection() as conn, conn.cursor() as cur:
        cur.execute(f"""SELECT {cols} FROM closed_incidents WHERE tenant_scope=%s AND closed_at > now() - (%s * interval '1 day')
                        AND (alert_titles ?| %s OR entities ?| %s) ORDER BY closed_at DESC LIMIT %s""",
                    (tenant_scope, int(days), list(titles) or [""], list(entities) or [""], int(limit)))
        names = [c.strip() for c in cols.split(",")]
        rows = [dict(zip(names, r)) for r in cur.fetchall()]
        for row in rows:
            row["ai_confidence"] = _confidence_api_value(row.get("ai_confidence"))
        stats = []
        if titles:
            cur.execute("""SELECT t, count(*), count(*) FILTER (WHERE classification='truePositive'),
                                  count(*) FILTER (WHERE classification='falsePositive'),
                                  count(*) FILTER (WHERE classification='informationalExpectedActivity'),
                                  count(*) FILTER (WHERE classification IS NULL OR classification IN ('unknown','')),
                                  jsonb_agg(DISTINCT determination) FILTER (WHERE determination IS NOT NULL),
                                  count(*) FILTER (WHERE agreement='agree'), count(*) FILTER (WHERE agreement IS NOT NULL AND agreement<>'no_ai_run'),
                                  max(closed_at)
                           FROM closed_incidents, jsonb_array_elements_text(alert_titles) t
                           WHERE tenant_scope=%s AND closed_at > now() - (%s * interval '1 day') AND t = ANY(%s)
                           GROUP BY t ORDER BY count(*) DESC""", (tenant_scope, int(days), list(titles)))
            stats = [{"alert_title": r[0], "closed": r[1], "true_positive": r[2], "false_positive": r[3], "benign_expected": r[4],
                      "unclassified": r[5], "determinations": r[6] or [], "ai_agreed": r[7], "ai_assessed": r[8], "last_closed": r[9]}
                     for r in cur.fetchall()]
        conn.commit()
        return rows, stats


def closed_title_summary(tenant_scope, days, limit):
    """Per alert title: closed incidents, analyst outcomes and how often the agents' verdict agreed (learning metric)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT t, count(*), count(*) FILTER (WHERE classification='truePositive'),
                              count(*) FILTER (WHERE classification IN ('falsePositive','informationalExpectedActivity')),
                              count(*) FILTER (WHERE agreement='agree'), count(*) FILTER (WHERE agreement='ai_too_high'),
                              count(*) FILTER (WHERE agreement='ai_missed'),
                              count(*) FILTER (WHERE agreement IN ('agree','ai_too_high','ai_missed','partial'))
                       FROM closed_incidents, jsonb_array_elements_text(alert_titles) t
                       WHERE tenant_scope=%s AND closed_at > now() - (%s * interval '1 day')
                       GROUP BY t ORDER BY count(*) DESC LIMIT %s""", (tenant_scope, int(days), int(limit)))
        rows = [{"alert_title": r[0], "closed": r[1], "true_positive": r[2], "false_or_benign": r[3], "ai_agree": r[4],
                 "ai_too_high": r[5], "ai_missed": r[6], "ai_assessed": r[7],
                 "agreement_rate": round(r[4] / r[7], 2) if r[7] else None} for r in cur.fetchall()]
        conn.commit()
        return rows


def closed_agreement_summary(tenant_scope, days):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT agreement, count(*) FROM closed_incidents WHERE tenant_scope=%s AND closed_at > now() - (%s * interval '1 day')
                       GROUP BY agreement""", (tenant_scope, int(days)))
        out = {(r[0] or "unknown"): r[1] for r in cur.fetchall()}
        conn.commit()
        return out


def footprint_query(tenant_scope, categories=None, search=None, limit=100, new_since_days=None):
    """Footprint items, biggest first; search matches name or version (case-insensitive substring)."""
    clauses, params = ["tenant_scope=%s"], [tenant_scope]
    if categories:
        clauses.append("category = ANY(%s)"); params.append(list(categories))
    if search:
        # Also match with separators removed: Defender names software 'microsoft .net_framework' or 'WindowsServer2019',
        # so 'Microsoft .NET Framework' or 'Windows Server' must still find them.
        compact = re.sub(r"[^a-z0-9]", "", search.lower())
        clauses.append("(name ILIKE %s OR version ILIKE %s OR (%s <> '' AND regexp_replace(lower(name), '[^a-z0-9]', '', 'g') LIKE %s))")
        params += [f"%{search}%", f"%{search}%", compact, f"%{compact}%"]
    if new_since_days:
        clauses.append("first_seen > now() - (%s * interval '1 day')"); params.append(int(new_since_days))
    with connection() as conn, conn.cursor() as cur:
        cur.execute(f"""SELECT category, name, version, device_type, count, detail, source, first_seen, last_seen
                        FROM tenant_footprint WHERE {' AND '.join(clauses)} ORDER BY category, count DESC LIMIT %s""", (*params, int(limit)))
        rows = cur.fetchall()
        cur.execute("SELECT category, count(*), max(last_seen) FROM tenant_footprint WHERE tenant_scope=%s GROUP BY category", (tenant_scope,))
        summary = {r[0]: {"items": r[1], "last_refresh": r[2]} for r in cur.fetchall()}
        conn.commit()
    return [{"category": r[0], "name": r[1], "version": r[2], "device_type": r[3],
             "count": int(r[4]) if isinstance(r[4], float) and r[4].is_integer() else r[4],
             "detail": r[5], "source": r[6],
             "first_seen": r[7], "last_seen": r[8]} for r in rows], summary


def exposure_priority_lookup(tenant_scope, keys):
    """Stored exposure_priority rows for normalized entity keys (device:<host>, user:<upn>, app:<id>, cloud:<name>),
    matched case-insensitively, plus the ranking's last refresh time."""
    keys = sorted({str(k).lower() for k in keys if k})
    if not keys:
        return {}, None
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT lower(name), count, detail, first_seen, last_seen FROM tenant_footprint
                       WHERE tenant_scope=%s AND category='exposure_priority' AND lower(name) = ANY(%s)""",
                    (tenant_scope, keys))
        rows = cur.fetchall()
        cur.execute("SELECT max(last_seen) FROM tenant_footprint WHERE tenant_scope=%s AND category='exposure_priority'",
                    (tenant_scope,))
        last_refresh = cur.fetchone()[0]
        conn.commit()
    found = {}
    for name, count, detail, first_seen, last_seen in rows:
        score = int(count) if isinstance(count, float) and count.is_integer() else count
        if name not in found or (score or 0) > (found[name]["score"] or 0):
            found[name] = {"score": score, "detail": detail, "first_seen": first_seen, "last_seen": last_seen}
    return found, last_refresh


def data_source_schemas_stale(tenant_scope, source, table_names, max_age_days=7):
    """Return source table names without a recent cached schema."""
    names = sorted({str(n).strip()[:200] for n in table_names if str(n).strip()})
    if not names:
        return []
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT table_name FROM data_source_schemas
                       WHERE tenant_scope=%s AND source=%s AND table_name=ANY(%s)
                         AND fetched_at >= now() - (%s * interval '1 day')""",
                    (tenant_scope, source, names, int(max_age_days)))
        fresh = {r[0] for r in cur.fetchall()}
        conn.commit()
    return [name for name in names if name not in fresh]


def data_source_schemas_upsert(tenant_scope, source, schemas):
    """Replace cached schemas for a source; each item has table, columns, and optional description."""
    with connection() as conn, conn.cursor() as cur:
        for item in schemas:
            name = str(item.get("table") or "").strip()[:200]
            if not name:
                continue
            columns = item.get("columns") or []
            cur.execute("""INSERT INTO data_source_schemas(tenant_scope,source,table_name,table_description,columns)
                           VALUES (%s,%s,%s,%s,%s::jsonb)
                           ON CONFLICT (tenant_scope,source,table_name) DO UPDATE SET
                             table_description=excluded.table_description, columns=excluded.columns, fetched_at=now()""",
                        (tenant_scope, source, name, (str(item.get("description") or "")[:2000] or None), json.dumps(columns)))
        cur.execute("DELETE FROM data_source_schemas WHERE tenant_scope=%s AND fetched_at < now() - interval '90 days'", (tenant_scope,))
        conn.commit()
    return len(schemas)


def data_source_schemas_get(tenant_scope, source, table_names):
    names = sorted({str(n).strip()[:200] for n in table_names if str(n).strip()})
    if not names:
        return []
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT table_name,table_description,columns,fetched_at FROM data_source_schemas
                       WHERE tenant_scope=%s AND source=%s AND table_name=ANY(%s) ORDER BY table_name""",
                    (tenant_scope, source, names))
        rows = [{"table": r[0], "description": r[1], "columns": r[2], "fetched_at": r[3]} for r in cur.fetchall()]
        conn.commit()
    return rows


def data_source_schemas_prune(tenant_scope, source, keep_table_names):
    """Remove cached schemas outside the current eligible table inventory."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM data_source_schemas WHERE tenant_scope=%s AND source=%s AND NOT (table_name = ANY(%s))",
                    (tenant_scope, source, list(keep_table_names or [])))
        deleted = cur.rowcount
        conn.commit()
        return deleted


def entity_history(tenant_scope, entity_keys, per_entity):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT entity_key, finding_id, scenario, run_key, incident_id, verdict, confidence, evidence, window_start, window_end, created_by, created_at,
                              EXTRACT(EPOCH FROM now()-created_at)::int
                       FROM (SELECT f.*, row_number() OVER (PARTITION BY entity_key ORDER BY created_at DESC) rn
                             FROM entity_findings f WHERE tenant_scope=%s AND entity_key = ANY(%s)) x
                       WHERE rn <= %s ORDER BY entity_key, created_at DESC""",
                    (tenant_scope, entity_keys, per_entity))
        rows = cur.fetchall()
        conn.commit()
        return [{"entity": r[0], "finding_id": r[1], "scenario": r[2], "run_key": r[3], "incident_id": r[4], "verdict": r[5],
                 "confidence": _confidence_api_value(r[6]), "evidence": r[7], "window_start": r[8], "window_end": r[9], "created_by": r[10],
                 "created_at": r[11], "age_minutes": r[12] // 60} for r in rows]


def trace_scenarios(otel_trace_id):
    """Scenarios that have a run in this Foundry trace (run keys are '<trace>:<scenario>')."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT DISTINCT scenario FROM investigation_runs WHERE trace_id LIKE %s", (otel_trace_id + ":%",))
        rows = cur.fetchall()
        conn.commit()
        return {r[0] for r in rows}


def trace_agents(otel_trace_id):
    """Agent name and version of every run in this Foundry trace, as recorded from the Foundry baggage header."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT scenario, COALESCE(agent_name, scenario), COALESCE(agent_version, '?'), min(started_at)
                       FROM investigation_runs WHERE trace_id LIKE %s GROUP BY 1, 2, 3 ORDER BY 4""", (otel_trace_id + ":%",))
        rows = cur.fetchall()
        conn.commit()
        return [(r[0], r[1], r[2]) for r in rows]


def recent_agent_runs(tenant_scope, lookback_hours=24, limit=50, exclude_trace_prefix=None):
    """Read recent Foundry run ledger entries and their MCP step summaries for health reporting."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT r.trace_id, r.incident_id, r.status, r.agent_name, r.agent_version,
                              r.started_at, r.last_step_at, r.finished_at, r.step_count,
                              COALESCE(s.failed_steps, 0), COALESCE(s.failed_tools, '[]'::json),
                              COALESCE(s.steps, '[]'::json),
                              COALESCE(s.failure_subjects, '[]'::json),
                              greatest(0, floor(extract(epoch from (now()-r.last_step_at)))::integer)
                       FROM investigation_runs r
                       LEFT JOIN LATERAL (
                           SELECT (SELECT count(*) FROM investigation_steps
                                   WHERE trace_id=r.trace_id AND status='error') AS failed_steps,
                                  (SELECT COALESCE(json_agg(DISTINCT tool), '[]'::json)
                                   FROM investigation_steps WHERE trace_id=r.trace_id AND status='error') AS failed_tools,
                                  (SELECT COALESCE(json_agg(json_build_object(
                                      'tool', tool, 'status', status, 'duration_ms', duration_ms,
                                      'at', created_at) ORDER BY created_at), '[]'::json)
                                   FROM (SELECT tool, status, duration_ms, created_at
                                         FROM investigation_steps WHERE trace_id=r.trace_id
                                         ORDER BY created_at DESC LIMIT 30) recent_steps) AS steps,
                                  (SELECT COALESCE(json_agg(json_build_object(
                                      'tool',tool,'failure_kind',failure_kind,'failure_code',failure_code,
                                      'failure_stage',failure_stage,'exception_type',exception_type,
                                      'upstream_service',upstream_service,
                                      'http_status',http_status,'upstream_error_code',upstream_error_code,
                                      'upstream_request_id',upstream_request_id,'created_at',created_at)
                                      ORDER BY created_at DESC), '[]'::json)
                                   FROM mcp_tool_failures f WHERE f.tenant_scope=r.tenant_scope
                                     AND f.trace_id=r.trace_id
                                     AND f.created_at > now() - (%s * interval '1 hour')) AS failure_subjects
                       ) s ON TRUE
                       WHERE r.tenant_scope=%s
                         AND r.started_at > now() - (%s * interval '1 hour')
                         AND (%s::text IS NULL OR split_part(r.trace_id, ':', 1) <> %s::text)
                       ORDER BY r.started_at DESC LIMIT %s""",
                    (int(lookback_hours), tenant_scope, lookback_hours, exclude_trace_prefix, exclude_trace_prefix, limit))
        rows = cur.fetchall()
        conn.commit()
        return [{"run_id": r[0], "trace_id": r[0].split(":", 1)[0], "incident_id": r[1], "status": r[2], "agent_name": r[3],
                 "agent_version": r[4], "started_at": r[5], "last_step_at": r[6],
                 "finished_at": r[7], "step_count": r[8], "failed_steps": r[9], "failed_tools": r[10], "steps": r[11],
                 "failure_subjects": r[12], "idle_seconds": r[13]}
                for r in rows]


def agent_run_summary(tenant_scope, lookback_hours=24, exclude_trace_prefix=None):
    """Return full-window run and tracked-step counts, independent of the displayed run limit."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""WITH recent AS (
                         SELECT r.trace_id,r.status,r.step_count,r.last_step_at,
                                (SELECT count(*) FROM investigation_steps s WHERE s.trace_id=r.trace_id AND s.status='error') AS failed_steps
                         FROM investigation_runs r
                         WHERE r.tenant_scope=%s AND r.started_at > now() - (%s * interval '1 hour')
                           AND (%s::text IS NULL OR split_part(r.trace_id, ':', 1) <> %s::text)
                       )
                       SELECT count(*),count(*) FILTER (WHERE failed_steps>0),
                              count(*) FILTER (WHERE status='completed'),count(*) FILTER (WHERE status='in_progress'),
                              count(*) FILTER (WHERE status='incomplete'),count(*) FILTER (WHERE status='abandoned'),
                              count(*) FILTER (WHERE status='superseded'),coalesce(sum(step_count),0),
                              coalesce(sum(failed_steps),0),
                              count(*) FILTER (WHERE status='in_progress' AND last_step_at < now() - interval '60 minutes')
                       FROM recent""", (tenant_scope, int(lookback_hours), exclude_trace_prefix, exclude_trace_prefix))
        row = cur.fetchone()
        conn.commit()
    total_steps, failed_steps = int(row[7]), int(row[8])
    return {"total_runs": int(row[0]), "runs_with_failed_steps": int(row[1]),
            "completed": int(row[2]), "in_progress": int(row[3]), "incomplete": int(row[4]),
            "abandoned": int(row[5]), "superseded": int(row[6]), "total_steps": total_steps,
            "failed_steps": failed_steps,
            "tracked_failure_rate": round(failed_steps / total_steps, 4) if total_steps else 0,
            "stale_in_progress": int(row[9])}


def active_runs(tenant_scope, minutes=10):
    """Agent runs still in progress with a tool step in the last minutes (the jobs app waits for idle time)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM investigation_runs WHERE tenant_scope=%s AND status='in_progress' AND last_step_at > now() - (%s * interval '1 minute')",
                    (tenant_scope, int(minutes)))
        n = cur.fetchone()[0]
        conn.commit()
        return int(n)


def scenario_tool_count(tenant_scope, scenario, tools, seconds):
    """Successful calls of these tools by one scenario (agent) across all runs in the last N seconds."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT count(*) FROM investigation_steps s JOIN investigation_runs r ON r.trace_id = s.trace_id
                       WHERE r.tenant_scope=%s AND r.scenario=%s AND s.tool = ANY(%s) AND s.status='ok'
                         AND s.created_at > now() - (%s * interval '1 second')""", (tenant_scope, scenario, list(tools), seconds))
        n = cur.fetchone()[0]
        conn.commit()
        return n


def run_step_args(trace_id, tools):
    """Arguments of this run's successful calls of the given tools, oldest first (from the step ledger)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT tool, args_digest FROM investigation_steps
                       WHERE trace_id=%s AND tool = ANY(%s) AND status IN ('ok','reused') AND args_digest IS NOT NULL
                       ORDER BY created_at""", (trace_id, list(tools)))
        rows = cur.fetchall()
        conn.commit()
    out = []
    for tool, digest in rows:
        try:
            args = json.loads(digest)
        except (TypeError, ValueError):
            continue
        if isinstance(args, dict):
            out.append((tool, args))
    return out


def run_written_incidents(trace_id, tools):
    """Incident IDs this run already wrote to (from the step ledger of successful write calls)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT DISTINCT args_digest FROM investigation_steps WHERE trace_id=%s AND tool = ANY(%s) AND status='ok'""",
                    (trace_id, list(tools)))
        rows = cur.fetchall()
        conn.commit()
    ids = set()
    for (digest,) in rows:
        try:
            ids.add(str(json.loads(digest).get("incident_id", "")).strip())
        except (TypeError, ValueError):
            continue
    return {i for i in ids if i}


def run_tool_count(trace_id, tool):
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM investigation_steps WHERE trace_id=%s AND tool=%s AND status='ok'", (trace_id, tool))
        n = cur.fetchone()[0]
        conn.commit()
        return n


def incident_sessions(tenant_scope, incident_id, exclude_trace_id=None, limit=10):
    """Most recent agent runs on an incident across all agents and scenarios (newest first)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute("""SELECT agent_name, agent_version, scenario, status, started_at, finished_at, step_count,
                              reused_steps, failed_steps, verdict, confidence, trace_id
                       FROM incident_sessions WHERE tenant_scope=%s AND incident_id=%s AND trace_id<>%s
                       ORDER BY started_at DESC LIMIT %s""", (tenant_scope, incident_id, exclude_trace_id or "", limit))
        rows = cur.fetchall()
        conn.commit()
        return [{"agent": r[0], "agent_version": r[1], "scenario": r[2], "status": r[3], "started_at": r[4],
                 "finished_at": r[5], "tool_calls": r[6], "from_memory": r[7], "failed": r[8],
                 "verdict": r[9], "confidence": _confidence_api_value(r[10]), "trace_id": r[11]} for r in rows]
