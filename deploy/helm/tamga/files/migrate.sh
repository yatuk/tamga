#!/bin/sh
# Applies the *.up.sql files in $MIGRATIONS_DIR to the database in
# $TAMGA_DB_URL, in file-name order, and records each one in the table
# tamga_schema_migrations so that a second run applies only what is new.
# Run by the migration Job of the Helm chart (templates/migrations.yaml).
#
# A file is not run inside a transaction: 002 uses CREATE INDEX CONCURRENTLY
# and 008 and 011 have their own BEGIN and COMMIT. A file that fails half way
# leaves what it did and is not recorded; fix the cause and run the Job again
# (helm upgrade), or finish by hand. 001, 010 and 011 fail when run a second
# time on the same database, which is why a database that already has the
# schema needs BASELINE.
set -eu

dir="${MIGRATIONS_DIR:-/migrations}"
wait_seconds="${WAIT_SECONDS:-300}"
baseline="${BASELINE:-}"

if [ -z "${TAMGA_DB_URL:-}" ]; then
  echo "TAMGA_DB_URL is not set" >&2
  exit 1
fi
case "$baseline" in
  *[!0-9]*)
    echo "BASELINE must be a migration number such as 021, not '$baseline'" >&2
    exit 1
    ;;
esac

# -X: no psqlrc. -q: no notices. ON_ERROR_STOP: a failing statement ends psql
# with a non-zero status. The URL is given as the option -d, not as the first
# argument: the Alpine C library stops reading options at the first argument.
sql() {
  psql -X -q -v ON_ERROR_STOP=1 -d "$TAMGA_DB_URL" "$@"
}
value() {
  sql -At -c "$1"
}

echo "waiting for the database, up to ${wait_seconds}s"
waited=0
until pg_isready -d "$TAMGA_DB_URL" -t 3 >/dev/null 2>&1; do
  if [ "$waited" -ge "$wait_seconds" ]; then
    echo "the database did not answer within ${wait_seconds}s" >&2
    exit 1
  fi
  sleep 3
  waited=$((waited + 3))
done

sql -c "CREATE TABLE IF NOT EXISTS tamga_schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"

recorded="$(value "SELECT count(*) FROM tamga_schema_migrations")"
if [ "$recorded" = "0" ]; then
  has_schema="$(value "SELECT to_regclass('public.organizations') IS NOT NULL")"
  if [ "$has_schema" = "t" ]; then
    if [ -z "$baseline" ]; then
      echo "the database already has the Tamga schema (table organizations) but no record of migrations." >&2
      echo "Set migrations.baseline to the number of the last migration it has, for example 021." >&2
      exit 1
    fi
    limit="$(expr "$baseline" + 0)"
    echo "recording the migrations up to $baseline as applied"
    for f in "$dir"/*.up.sql; do
      version="$(basename "$f" .up.sql)"
      number="$(expr "${version%%_*}" + 0)"
      if [ "$number" -le "$limit" ]; then
        sql -c "INSERT INTO tamga_schema_migrations (version) VALUES ('$version') ON CONFLICT DO NOTHING"
      fi
    done
  fi
fi

applied=0
for f in "$dir"/*.up.sql; do
  version="$(basename "$f" .up.sql)"
  already="$(value "SELECT 1 FROM tamga_schema_migrations WHERE version = '$version'")"
  if [ -n "$already" ]; then
    continue
  fi
  echo "applying $version"
  sql -f "$f"
  sql -c "INSERT INTO tamga_schema_migrations (version) VALUES ('$version')"
  applied=$((applied + 1))
done
echo "done: $applied applied, schema is current"
