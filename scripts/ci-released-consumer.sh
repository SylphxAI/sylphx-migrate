#!/usr/bin/env bash
set -euo pipefail
export PGHOST=127.0.0.1 PGPORT=55476 PGUSER=postgres PGDATABASE=migrate_consumer
export PGPASSWORD=$(openssl rand -hex 24)
export POSTGRES_PASSWORD=$PGPASSWORD POSTGRES_DB=$PGDATABASE
id=$(docker run -d -e POSTGRES_PASSWORD -e POSTGRES_DB -p 127.0.0.1:55476:5432 postgres:16)
trap 'docker rm -f "$id" >/dev/null' EXIT
for i in {1..60}; do
  if psql -XwtAc 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep 1
done
env -i PATH=/usr/bin:/bin PGHOST="$PGHOST" PGPORT="$PGPORT" PGUSER="$PGUSER" \
  PGDATABASE="$PGDATABASE" PGPASSWORD="$PGPASSWORD" bash scripts/released-consumer.sh
