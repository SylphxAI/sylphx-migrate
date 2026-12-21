#!/usr/bin/env bash
set -euo pipefail
# Verify DDL isolation and row visibility through independent logins, not SET ROLE.
query() { psql -XwAtq -v ON_ERROR_STOP=1 "$1" -c "$2"; }
for role in app xt migrator; do
  case $role in
    app) url=$TEST_APP_DATABASE_URL ;;
    xt) url=$TEST_XT_DATABASE_URL ;;
    migrator) url=$TEST_MIGRATOR_DATABASE_URL ;;
  esac
  test "$(query "$url" "SELECT rolname FROM pg_roles WHERE rolname = current_user
    AND NOT (rolsuper OR rolbypassrls OR rolinherit)
    AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member = pg_roles.oid)")" = "fixture_$role"
done
query "$TEST_MIGRATOR_DATABASE_URL" '
  CREATE TABLE public.ci_scope (owner_name name NOT NULL);
  INSERT INTO public.ci_scope VALUES ($$fixture_app$$), ($$fixture_xt$$);
  ALTER TABLE public.ci_scope ENABLE ROW LEVEL SECURITY;
  CREATE POLICY own_rows ON public.ci_scope USING (owner_name = current_user);
  GRANT SELECT ON public.ci_scope TO fixture_app, fixture_xt;'
for url in "$TEST_APP_DATABASE_URL" "$TEST_XT_DATABASE_URL"; do
  test "$(query "$url" "SELECT NOT has_schema_privilege('public','CREATE') AND
    count(*) = 1 AND bool_and(owner_name = current_user) FROM public.ci_scope")" = t
done
query "$TEST_MIGRATOR_DATABASE_URL" 'REVOKE SELECT ON public.ci_scope FROM fixture_app, fixture_xt;'
for url in "$TEST_APP_DATABASE_URL" "$TEST_XT_DATABASE_URL"; do
  test "$(query "$url" "SELECT has_table_privilege('public.ci_scope','SELECT')")" = f
done
query "$TEST_MIGRATOR_DATABASE_URL" 'DROP TABLE public.ci_scope;'
