"""Create the Function's Microsoft Entra database role and its schema. Idempotent.

Runs as the PostgreSQL Entra administrator (the operator). The access token is read from the
PGPASSWORD environment variable (az account get-access-token --resource-type oss-rdbms), never argv.

Result:
  - role <function-app-name> mapped to the Function's managed identity object ID (non-admin)
  - schema <schema> in <database>, owned by that role (the Function creates its tables there)
  - the operator is a member of the Function role, so it can query the Function's tables
"""
import argparse
import os
import sys

import psycopg
from psycopg import sql


def connect(host, user, dbname):
    return psycopg.connect(host=host, port=5432, dbname=dbname, user=user,
                           password=os.environ["PGPASSWORD"], sslmode="require", autocommit=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--admin-user", required=True, help="Entra admin login name (UPN or group name)")
    parser.add_argument("--function-role", required=True, help="Role name, normally the Function App name")
    parser.add_argument("--function-object-id", required=True, help="Managed identity principal (object) ID")
    parser.add_argument("--database", default="defender_mcp")
    parser.add_argument("--schema", default="mcp")
    parser.add_argument("--member-of", default="", help="Optional: make this role a member of an existing role (the jobs app acts as the MCP role that owns the schema); no schema is created")
    args = parser.parse_args()
    if not os.environ.get("PGPASSWORD"):
        sys.exit("PGPASSWORD (Entra access token) is not set.")

    role = sql.Identifier(args.function_role)
    admin = sql.Identifier(args.admin_user)

    # Entra principals are created from the 'postgres' database.
    with connect(args.host, args.admin_user, "postgres") as conn:
        exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (args.function_role,)).fetchone()
        if not exists:
            conn.execute("SELECT * FROM pgaadauth_create_principal_with_oid(%s, %s, 'service', false, false)",
                         (args.function_role, args.function_object_id))
            print(f"created Entra role {args.function_role}")
        member = conn.execute(
            "SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid JOIN pg_roles u ON u.oid = m.member "
            "WHERE r.rolname = %s AND u.rolname = %s", (args.function_role, args.admin_user)).fetchone()
        if not member:
            conn.execute(sql.SQL("GRANT {} TO {}").format(role, admin))
            print(f"granted {args.function_role} to {args.admin_user}")

    if args.member_of:
        # Second app (jobs): its own Entra login, then member of the MCP role, so it can SET ROLE to the schema owner.
        with connect(args.host, args.admin_user, args.database) as conn:
            conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(args.database), role))
            granted = conn.execute(
                "SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid JOIN pg_roles u ON u.oid = m.member "
                "WHERE r.rolname = %s AND u.rolname = %s", (args.member_of, args.function_role)).fetchone()
            if not granted:
                conn.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(args.member_of), role))
                print(f"granted {args.member_of} to {args.function_role}")
        return

    with connect(args.host, args.admin_user, args.database) as conn:
        conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(args.database), role))
        conn.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {} AUTHORIZATION {}").format(sql.Identifier(args.schema), role))
        owner = conn.execute("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = %s",
                             (args.schema,)).fetchone()[0]
        if owner != args.function_role:
            sys.exit(f"schema {args.schema} is owned by {owner}, expected {args.function_role}")
        print(f"schema {args.database}.{args.schema} owned by {args.function_role}")


if __name__ == "__main__":
    main()
