#!/usr/bin/env bash
set -euo pipefail

cargo build --locked --bin sylphx-migrate
BIN="$PWD/target/debug/sylphx-migrate"
"$BIN" --version

PG_CONTAINER=""
cleanup() {
  if [ -n "$PG_CONTAINER" ]; then
    docker rm -f "$PG_CONTAINER" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

for pg in 17 18; do
  echo "::group::Live PostgreSQL ${pg} E2E & MCP Handshake"
  PG_CONTAINER="sylphx-migrate-ci-pg-${pg}-$$"
  PGPASSWORD=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
  export PGHOST=127.0.0.1 PGUSER=postgres PGPASSWORD

  docker rm -f "$PG_CONTAINER" >/dev/null 2>&1 || true
  docker run -d --name "$PG_CONTAINER" \
    -e POSTGRES_USER=postgres \
    -e POSTGRES_PASSWORD="$PGPASSWORD" \
    -e POSTGRES_DB=app_test \
    -p 127.0.0.1:5432:5432 \
    -p 127.0.0.1:15432:5432 \
    "postgres:${pg}" >/dev/null

  ready=0
  for _ in $(seq 1 30); do
    if docker exec "$PG_CONTAINER" pg_isready -U postgres -d app_test >/dev/null 2>&1 && \
       psql -X -v ON_ERROR_STOP=1 -d app_test -Atc 'SELECT 1' >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  test "$ready" -eq 1 || { echo "::error::postgres:${pg} failed readiness"; exit 1; }

  # Online DDL fixtures refuse the default port; use the second loopback binding.
  PGPORT=15432 cargo test --locked -p sylphx-migrate --features live-postgres --test live_online_ddl

  work=$(mktemp -d)
  # Fail closed and adopt data-migrate history without replay.
  createdb legacy_test
  PGDATABASE=legacy_test
  export PGDATABASE
  sql() { psql -X -v ON_ERROR_STOP=1 -Atc "$1"; }
  mig_dir="$work/legacy-migs"
  mkdir -p "$mig_dir"
  file="$mig_dir/20261220000001_create_items.sql"
  echo 'CREATE TABLE legacy_items (id bigint PRIMARY KEY);' > "$file"
  sha=$(sha256sum "$file" | cut -d' ' -f1)
  legacy=_data_migrate._data_schema_migrations
  native=_sylphx_migrate.schema_migrations
  sql "CREATE SCHEMA _data_migrate;
       CREATE TABLE $legacy (version bigint PRIMARY KEY, checksum text NOT NULL, origin text NOT NULL, completed boolean NOT NULL);
       INSERT INTO $legacy VALUES (20261220000001, '$sha', 'native', true);"
  psql -X -v ON_ERROR_STOP=1 -f "$file"
  oid=$(sql "SELECT 'legacy_items'::regclass::oid")
  run_mig() {
    "$BIN" "$@" --dir "$mig_dir" --addr 127.0.0.1:5432 \
      --user "$PGUSER" --database "$PGDATABASE" --password-env PGPASSWORD
  }
  for action in plan apply; do
    if run_mig "$action" > "$work/$action.log" 2>&1; then exit 1; fi
    grep -F 'run import-data-migrate first' "$work/$action.log"
    test "$(sql "SELECT to_regclass('$native') IS NULL")" = t
  done
  sql "UPDATE $legacy SET completed=false"
  if run_mig import-data-migrate; then exit 1; fi
  sql "UPDATE $legacy SET completed=true, checksum=repeat('0',64)"
  if run_mig import-data-migrate; then exit 1; fi
  test "$(sql "SELECT to_regclass('$native') IS NULL")" = t
  sql "UPDATE $legacy SET checksum='$sha'"
  run_mig import-data-migrate | grep -F 'imported=1 already_present=0'
  run_mig import-data-migrate --json | grep -F '"already_present":1'
  "$BIN" lint --dir "$mig_dir" --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["clean"] and d["migrations"] == 1'
  run_mig plan --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["bootstrapped"] and d["pending"] == 0'
  run_mig plan | grep -F 'already_applied=1 pending=0'
  run_mig apply | grep -F 'applied=0 already_applied=1 units_executed=0'
  test "$(sql "SELECT 'legacy_items'::regclass::oid")" = "$oid"
  test "$(sql "SELECT * FROM $legacy")" = "20261220000001|$sha|native|t"
  createdb -T legacy_test index_test
  cargo test -p sylphx-migrate --test ledger_api -- --ignored
  # Recheck optional evidence on a repeat, even if core fields still match.
  sql "ALTER TABLE $legacy ADD COLUMN statement_approvals text,
       ADD COLUMN concurrent_index_table_oid bigint;
       UPDATE $legacy SET statement_approvals='unverified';"
  if run_mig import-data-migrate; then exit 1; fi
  sql "UPDATE $legacy SET statement_approvals=NULL, concurrent_index_table_oid=$oid"
  if run_mig import-data-migrate; then exit 1; fi
  test "$(sql "SELECT count(*) FROM $native WHERE statement_approvals IS NULL AND concurrent_index_table_oid IS NULL")" = 1

  source scripts/ci-ledger-takeover.sh

  # Frozen sequential history: keep the original marker INSERT and the
  # existing account identity. Only the reviewed contract may run it.
  createdb sequential_test
  PGDATABASE=sequential_test
  mig_dir="$work/sequential"
  mkdir "$mig_dir"
  cat > "$mig_dir/0018_initial.sql" <<'SQL'
CREATE TABLE accounts (id uuid PRIMARY KEY, label text NOT NULL, external_id text UNIQUE);
CREATE TABLE schema_version (version integer PRIMARY KEY);
CREATE TABLE obsolete (id integer PRIMARY KEY);
INSERT INTO schema_version (version) VALUES (18);
SQL
  opts=(--allow-legacy-sequential-versions)
  run_mig apply "${opts[@]}"
  sql "INSERT INTO accounts VALUES ('018f0100-0000-7000-8000-000000000051', 'Canary', 'ref-00018')"
  prior=$(sql "SELECT * FROM $native WHERE version=18")
  file="$mig_dir/0051_retire.sql"
  cat > "$file" <<'SQL'
SET lock_timeout = '5s';
-- contract: retired unused table after drain
DROP TABLE IF EXISTS obsolete;
INSERT INTO schema_version (version) VALUES (51) ON CONFLICT DO NOTHING;
SQL
  sha=$(sha256sum "$file" | cut -d' ' -f1)
  echo "[{\"file\":\"0051_retire.sql\",\"sha256\":\"$sha\",\"findings\":[],\"engine_finding\":\"MIG105\",\"justification\":\"unused table after drain\"}]" > "$work/pin.json"
  if run_mig apply "${opts[@]}" --allow-contract; then exit 1; fi
  opts+=(--legacy-lint-baseline "$work/pin.json")
  if run_mig apply "${opts[@]}"; then exit 1; fi
  run_mig apply "${opts[@]}" --phase expand | grep -F 'applied=0 already_applied=1 units_executed=0'
  run_mig apply "${opts[@]}" --phase contract | grep -F 'applied=1 already_applied=1 units_executed=1'
  run_mig apply "${opts[@]}" --phase contract | grep -F 'applied=0 already_applied=2 units_executed=0'
  test "$(sql 'SELECT * FROM accounts')" = '018f0100-0000-7000-8000-000000000051|Canary|ref-00018'
  test "$(sql 'SELECT version FROM schema_version ORDER BY version')" = $'18\n51'
  test "$(sql "SELECT to_regclass('obsolete') IS NULL")" = t
  test "$(sql "SELECT * FROM $native WHERE version=18")" = "$prior"
  test "$(sql "SELECT checksum FROM $native WHERE version=51 AND completed")" = "$sha"
  PGDATABASE=legacy_test
  mig_dir="$work/legacy-migs"

  # Verify crash recovery, restricted takeover and logical replication.
  unset PGDATABASE
  psql -X -v ON_ERROR_STOP=1 -d app_test -c "ALTER SYSTEM SET wal_level = logical"
  docker restart "$PG_CONTAINER" >/dev/null
  ready=0
  for _ in $(seq 1 30); do
    if docker exec "$PG_CONTAINER" pg_isready -U postgres -d app_test >/dev/null 2>&1 && \
       psql -X -v ON_ERROR_STOP=1 -d app_test -Atc 'SELECT 1' >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  test "$ready" -eq 1 || { echo "::error::postgres:${pg} failed readiness after restart"; exit 1; }
  test "$(psql -X -d app_test -Atc 'SHOW wal_level')" = logical
  for db in recovery_test takeover_test cdc_source cdc_target; do createdb "$db"; done
  psql -X -v ON_ERROR_STOP=1 -d takeover_test -v pw="$PGPASSWORD" <<'SQL'
CREATE ROLE fixture_owner LOGIN PASSWORD :'pw';
CREATE SCHEMA _sylphx_migrate AUTHORIZATION fixture_owner;
GRANT USAGE, CREATE ON SCHEMA public TO fixture_owner;
SQL
  cargo test -p sylphx-migrate --test live_pg_takeover -- --ignored

  # Live PG plan -> apply -> idempotence -> prove -> MCP E2E.
  e2e_dir="$work/e2e-migs"
  mkdir -p "$e2e_dir"
  cat <<'SQL' > "$e2e_dir/20261220000001_create_items.sql"
CREATE TABLE app_items (
  id bigint PRIMARY KEY,
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
SQL

  "$BIN" lint --dir "$e2e_dir"
  "$BIN" audit --dir "$e2e_dir" --json > "$work/audit.json"

  set +e
  PLAN1=$("$BIN" plan --dir "$e2e_dir" --addr 127.0.0.1:5432 --user postgres --database app_test --password-env PGPASSWORD)
  PLAN_RC=$?
  set -e
  echo "$PLAN1"
  test "$PLAN_RC" -eq 3 -o "$PLAN_RC" -eq 0
  echo "$PLAN1" | grep -q "already_applied=0 pending=1"

  "$BIN" apply --dir "$e2e_dir" --addr 127.0.0.1:5432 --user postgres --database app_test --password-env PGPASSWORD
  COUNT=$(psql -h 127.0.0.1 -U postgres -d app_test -tAc "SELECT count(*) FROM _sylphx_migrate.schema_migrations WHERE version = 20261220000001 AND completed = true;")
  test "$COUNT" -eq 1
  psql -h 127.0.0.1 -U postgres -d app_test -c "INSERT INTO app_items (id, name) VALUES (1, 'verified');"

  PLAN2=$("$BIN" plan --dir "$e2e_dir" --addr 127.0.0.1:5432 --user postgres --database app_test --password-env PGPASSWORD)
  echo "$PLAN2"
  echo "$PLAN2" | grep -q "already_applied=1 pending=0"
  "$BIN" apply --dir "$e2e_dir" --addr 127.0.0.1:5432 --user postgres --database app_test --password-env PGPASSWORD

  psql -h 127.0.0.1 -U postgres -d app_test -c "CREATE DATABASE shadow_proof_db;"
  "$BIN" prove --dir "$e2e_dir" --shadow-url "postgres://postgres:${PGPASSWORD}@127.0.0.1:5432/shadow_proof_db" --json > "$work/prove.json"
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d.get("passed") is True, d; print("prove ok:", d.get("receipt_sha256"))' "$work/prove.json"

  python3 - "$BIN" <<'PY'
import json, subprocess, sys
bin_path = sys.argv[1]
msgs = [
    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"ci","version":"1"}}},
    {"jsonrpc":"2.0","method":"notifications/initialized"},
    {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}},
    {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"migrate_audit_sql","arguments":{"sql":"CREATE INDEX idx_bad ON users(email);"}}},
    {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"migrate_diff","arguments":{"current_sql":"CREATE TABLE t(id bigint PRIMARY KEY);","desired_sql":"CREATE TABLE t(id bigint PRIMARY KEY, email text NOT NULL);"}}},
]
p = subprocess.run([bin_path, "mcp"], input="\n".join(json.dumps(m) for m in msgs) + "\n", text=True, capture_output=True, check=True)
lines = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
assert len(lines) == 4, f"Expected 4 replies, got {len(lines)}"
assert lines[0]["id"] == 1 and lines[0]["result"]["protocolVersion"] == "2025-03-26"
assert lines[1]["id"] == 2 and len(lines[1]["result"]["tools"]) == 6
audit_res = json.loads(lines[2]["result"]["content"][0]["text"])
assert audit_res["errors"] >= 1 and any(f["code"] == "MIG104" for f in audit_res["findings"])
diff_res = json.loads(lines[3]["result"]["content"][0]["text"])
assert len(diff_res["ops"]) == 1 and diff_res["ops"][0]["lock"]["requires_online_ddl"] is True
print("MCP JSON-RPC 2.0 E2E PASS")
PY

  rm -rf "$work"
  docker rm -f "$PG_CONTAINER" >/dev/null
  PG_CONTAINER=""
  echo "::endgroup::"
done

# Hosted Ubuntu supplies PostgreSQL, but its workspace need not support reflinks.
if ! command -v mkfs.btrfs >/dev/null; then
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends btrfs-progs
fi
pg_bins=(/usr/lib/postgresql/*/bin)
export PG_BINDIR="${pg_bins[-1]}"
"$PG_BINDIR/initdb" --version
"$PG_BINDIR/postgres" --version

cow=$(mktemp -d)
cleanup_cow() {
  if mountpoint -q "$cow/fs"; then
    sudo umount "$cow/fs" || return 1
  fi
  rm -rf "$cow"
}
trap cleanup_cow EXIT
mkdir "$cow/fs"
truncate -s 1G "$cow/disk"
mkfs.btrfs -q "$cow/disk"
sudo mount -t btrfs -o loop,nodev,nosuid "$cow/disk" "$cow/fs"
sudo chown "$(id -u):$(id -g)" "$cow/fs"
TMPDIR="$cow/fs" cargo test --locked -p sylphx-migrate --features live-postgres --test live_shadow_cow
