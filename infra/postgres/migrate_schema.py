#!/usr/bin/env python3
"""Apply the PostgreSQL schema migrations as the Entra operator, acting as the schema owner."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import psycopg
from psycopg import sql

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "mcp" / "defender"))
import schema_migrations  # noqa: E402


def migrate(host: str, admin_user: str, schema_owner: str, database: str, schema: str) -> list[str]:
    if not os.environ.get("PGPASSWORD"):
        raise RuntimeError("PGPASSWORD (Entra access token) is not set")

    applied: list[str] = []
    with psycopg.connect(host=host, port=5432, dbname=database, user=admin_user,
                         password=os.environ["PGPASSWORD"], sslmode="require", autocommit=True) as conn:
        conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(schema_owner)))
        conn.execute(sql.SQL("SET search_path TO {}, pg_catalog").format(sql.Identifier(schema)))
        conn.execute("SET lock_timeout TO '3s'")
        conn.execute("SET statement_timeout TO '10min'")
        locked = conn.execute("SELECT pg_try_advisory_lock(%s)", (schema_migrations.MIGRATION_LOCK_ID,)).fetchone()[0]
        if not locked:
            raise RuntimeError("Another schema migration or legacy schema initializer holds the migration lock")
        try:
            ledger_exists = conn.execute("SELECT to_regclass('mcp_schema_migrations')").fetchone()[0] is not None
            baseline = False
            if not ledger_exists:
                with conn.cursor() as cur:
                    empty = schema_migrations.schema_is_empty(cur)
                    if not empty:
                        if not schema_migrations.baseline_is_current(cur):
                            raise RuntimeError(
                                "Unversioned PostgreSQL schema is not the current baseline; "
                                "no changes were applied. A targeted upgrade migration is required."
                            )
                        baseline = True
                with conn.transaction():
                    conn.execute(
                        "CREATE TABLE mcp_schema_migrations ("
                        "version integer PRIMARY KEY, name text NOT NULL, baseline boolean NOT NULL DEFAULT false, "
                        "applied_at timestamptz NOT NULL DEFAULT now())"
                    )
                rows = []
            else:
                rows = conn.execute(
                    "SELECT version, baseline FROM mcp_schema_migrations ORDER BY version"
                ).fetchall()
            versions = [int(row[0]) for row in rows]
            if versions and versions != list(range(1, max(versions) + 1)):
                raise RuntimeError("Schema migration ledger has a version gap")
            current = max(versions, default=0)
            if current > schema_migrations.SCHEMA_VERSION:
                raise RuntimeError(
                    f"Database schema version {current} is newer than this code "
                    f"({schema_migrations.SCHEMA_VERSION})"
                )

            if current == 0:
                if ledger_exists:
                    with conn.cursor() as cur:
                        empty = schema_migrations.schema_is_empty(cur)
                        if not empty:
                            if not schema_migrations.baseline_is_current(cur):
                                raise RuntimeError(
                                    "Unversioned PostgreSQL schema is not the current baseline; "
                                    "no changes were applied. A targeted upgrade migration is required."
                                )
                            baseline = True
                if baseline:
                    with conn.transaction():
                        conn.execute(
                            "INSERT INTO mcp_schema_migrations(version,name,baseline) "
                            "VALUES (%s,%s,true)", (1, "baseline-current-schema")
                        )
                    applied.append("1 (baseline verified)")
                    current = 1

            for version in range(current + 1, schema_migrations.SCHEMA_VERSION + 1):
                with conn.transaction():
                    with conn.cursor() as cur:
                        schema_migrations.apply_schema_migration(cur, version)
                    conn.execute(
                        "INSERT INTO mcp_schema_migrations(version,name,baseline) VALUES (%s,%s,false)",
                        (version, f"schema-v{version}"),
                    )
                applied.append(str(version))
        finally:
            conn.execute("SELECT pg_advisory_unlock(%s)", (schema_migrations.MIGRATION_LOCK_ID,))

    return applied


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--admin-user", required=True, help="Current Entra operator login name")
    parser.add_argument("--schema-owner", required=True, help="MCP Function role that owns schema mcp")
    parser.add_argument("--database", default="defender_mcp")
    parser.add_argument("--schema", default="mcp")
    args = parser.parse_args()
    try:
        applied = migrate(args.host, args.admin_user, args.schema_owner, args.database, args.schema)
    except Exception as exc:
        sqlstate = getattr(exc, "sqlstate", None)
        suffix = f", sqlstate={sqlstate}" if isinstance(sqlstate, str) else ""
        print(f"PostgreSQL schema migration failed ({type(exc).__name__}{suffix}).", file=sys.stderr)
        return 1
    print(f"PostgreSQL schema version {schema_migrations.SCHEMA_VERSION} ready; applied: {', '.join(applied) if applied else 'none'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
