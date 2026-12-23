# Sourced by ci-live-postgres-e2e.sh inside its disposable PG17/18 loop.
# No legacy executor: source receipts must come from the database, not the tree.
(
  createdb atlas_test
  export PGDATABASE=atlas_test
  mig_dir="$work/atlas"
  mkdir "$mig_dir"
  name=20261220000003_preserved.sql
  echo 'CREATE TABLE preserved (id bigint PRIMARY KEY);' > "$mig_dir/$name"
  echo 'CREATE TABLE late (id bigint PRIMARY KEY);' > "$mig_dir/20261220000001_late.sql"
  echo 'CREATE TABLE later (id bigint PRIMARY KEY);' > "$mig_dir/20261220000004_later.sql"
  sql 'CREATE TABLE preserved (id bigint PRIMARY KEY); INSERT INTO preserved VALUES (42);
       CREATE TABLE revisions (version text, hash text, applied int, total int, type int, error text);'
  oid=$(sql "SELECT 'preserved'::regclass::oid")
  sha=$(sha256sum "$mig_dir/$name" | cut -d' ' -f1)
  digest=$({ printf %s "$name"; cat "$mig_dir/$name"; } | openssl dgst -sha256 -binary | openssl base64 -A)
  filename_only=$(printf %s "$name" | openssl dgst -sha256 -binary | openssl base64 -A)
  reject() {
    local reason=$1
    shift
    if run_mig "$@" > "$work/rejection" 2>&1; then echo "expected $reason" >&2; exit 1; fi
    grep -F "$reason" "$work/rejection"
  }
  takeover=(import-atlas --source-table public.revisions)
  reject 'legacy table is missing' import-atlas
  sql "INSERT INTO revisions VALUES ('20261220000003','$filename_only',1,1,2,NULL)"
  reject 'legacy digest evidence did not match SQL' "${takeover[@]}"
  sql "UPDATE revisions SET hash='$digest'; INSERT INTO revisions SELECT * FROM revisions"
  reject 'multiple history rows' "${takeover[@]}"
  test "$(sql "SELECT to_regclass('$native') IS NULL")" = t
  sql 'DELETE FROM revisions WHERE ctid = (SELECT ctid FROM revisions LIMIT 1)'
  run_mig "${takeover[@]}" | grep -F 'imported=1 already_present=0'
  run_mig "${takeover[@]}" | grep -F 'imported=0 already_present=1'
  receipt=$(sql "SELECT * FROM $native WHERE version=20261220000003")
  test "$(sql "SELECT checksum FROM $native WHERE origin='atlas_takeover' AND completed")" = "$sha"
  run_mig plan --json | python3 -c 'import json,sys; p=json.load(sys.stdin); assert p["already_applied_versions"]==["20261220000003"] and p["pending_versions"]==["20261220000001","20261220000004"],p'
  # Negative candidates are separate directories, never edits to applied SQL.
  (
    mig_dir="$work/invalid"
    mkdir "$mig_dir"
    cp "$work/atlas/20261220000001_late.sql" "$mig_dir/"
    reject 'missing file for recorded migration' plan
    echo 'CREATE TABLE changed (id bigint PRIMARY KEY);' > "$mig_dir/$name"
    reject 'checksum mismatch' apply
    cp "$work/atlas/$name" "$mig_dir/20261220000003_duplicate.sql"
    reject 'multiple files for migration' plan
  )
  run_mig apply | grep -F 'applied=2 already_applied=1'
  run_mig apply | grep -F 'applied=0 already_applied=3 units_executed=0'
  test "$(sql "SELECT * FROM $native WHERE version=20261220000003")" = "$receipt"
  test "$(sql "SELECT 'preserved'::regclass::oid, id FROM preserved")" = "$oid|42"
  test "$(sql 'SELECT hash FROM revisions')" = "$digest"
  echo 'Atlas source receipts, set difference and replay guards PASS'
)

(
  createdb sequential_import_test
  export PGDATABASE=sequential_import_test
  mig_dir="$work/sha-history"
  mkdir "$mig_dir"
  sql 'CREATE TABLE history (id bigint PRIMARY KEY, file text, sha256 text, source text,
       started_at timestamptz, finished_at timestamptz, destructive_overrides text[])'
  for id in 1 12 123 1234 12345 123456 1234567; do
    name="${id}_item.sql"
    echo "CREATE TABLE item_$id (id bigint PRIMARY KEY);" > "$mig_dir/$name"
    sha=$(sha256sum "$mig_dir/$name" | cut -d' ' -f1)
    sql "CREATE TABLE item_$id (id bigint PRIMARY KEY);
         INSERT INTO history VALUES ($id,'$name','$sha','native',now(),now(),'{}')"
  done
  takeover=(import-sha256 --source-table public.history)
  if run_mig "${takeover[@]}"; then exit 1; fi
  opts=(--allow-legacy-sequential-versions)
  run_mig "${takeover[@]}" "${opts[@]}" | grep -F 'imported=7 already_present=0'
  run_mig "${takeover[@]}" "${opts[@]}" | grep -F 'imported=0 already_present=7'
  test "$(sql "SELECT count(*) FROM history h JOIN $native m ON h.id=m.version AND h.sha256=m.checksum WHERE m.completed")" = 7
  prior=$(sql "SELECT * FROM $native ORDER BY version")
  run_mig apply "${opts[@]}" | grep -F 'applied=0 already_applied=7 units_executed=0'
  test "$(sql "SELECT * FROM $native ORDER BY version")" = "$prior"
  createdb sequential_fresh_test
  export PGDATABASE=sequential_fresh_test
  run_mig apply "${opts[@]}" --through 1234 | grep -F 'applied=4 already_applied=0'
  # Race two CLI processes. Only one can run the three remaining non-idempotent DDLs.
  competing_apply() {
    if ! run_mig apply "${opts[@]}" > "$1" 2>&1; then
      grep -qF 'migration writer claim already held or contended' "$1"
    fi
  }
  competing_apply "$work/first" & first=$!
  competing_apply "$work/second" & second=$!
  wait "$first"
  wait "$second"
  cat "$work/first" "$work/second"
  test "$(grep -hF 'applied=3 already_applied=4 units_executed=3' "$work/first" "$work/second" | wc -l)" = 1
  test "$(sql "SELECT count(*) FROM $native WHERE completed")" = 7
  run_mig apply "${opts[@]}" | grep -F 'applied=0 already_applied=7 units_executed=0'
  echo 'Sequential 1–7 digit SHA takeover and fresh bootstrap PASS'
)
