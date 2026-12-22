#!/usr/bin/env bash
# Independent Linux x86_64 consumer. Only use an empty disposable database.
set -euo pipefail
: "${PGHOST:?}" "${PGPORT:?}" "${PGUSER:?}" "${PGDATABASE:?}" "${PGPASSWORD:?}"
[[ $PGHOST == 127.0.0.1 && $PGDATABASE == migrate_consumer ]]
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
asset=sylphx-migrate-linux-amd64.tar.gz
sha=c69a6c72afb7a975e303bd564c22f21446b130af781fb33fde977278c7b3afe9
curl -qfsSL --retry 3 "https://github.com/SylphxAI/sylphx-migrate/releases/download/v0.2.2/$asset" -o "$asset"
echo "$sha  $asset" | sha256sum -c -
tar xzf "$asset"
bin=$work/sylphx-migrate-linux-amd64/sylphx-migrate
[[ $("$bin" --version) == 'sylphx-migrate 0.2.2' ]]
mkdir migrations
sql() { psql -XAtw -v ON_ERROR_STOP=1 -c "$1"; }
migrate() { "$bin" "$1" --dir migrations --addr "$PGHOST:$PGPORT" --user "$PGUSER" --database "$PGDATABASE" --password-env PGPASSWORD; }
version=$(sql 'SHOW server_version_num')
file=migrations/20261220000001_items.sql
echo 'CREATE TABLE items (id bigint PRIMARY KEY);' > "$file"
migrate apply
sql 'INSERT INTO items VALUES (42)'
echo 'ALTER TABLE items ADD COLUMN label text;' > migrations/20261220000002_label.sql
migrate apply
sql "UPDATE items SET label='kept' WHERE id=42"
migrate apply | grep -F 'applied=0 already_applied=2 units_executed=0'
echo 'CREATE TABLE unexpected (id bigint PRIMARY KEY);' >> "$file"
if migrate apply > refusal 2>&1; then exit 1; fi
grep -i checksum refusal
[[ $(sql 'SELECT id,label FROM items') == '42|kept' ]]
[[ $(sql 'SELECT count(*) FROM _sylphx_migrate.schema_migrations WHERE completed') == 2 ]]
[[ $(sql "SELECT to_regclass('unexpected') IS NULL") == t ]]
echo "PASS PostgreSQL $version; v0.2.2 sha256:$sha; create, populated expand, repeat, checksum refusal"
