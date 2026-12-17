# Waits until the database has the migration $LAST_MIGRATION (or, without it,
# accepts connections), Redis at $REDIS_HOST listens, and the classifier at
# $CLASSIFIER_HOST listens: it opens its port only once its model is loaded.
# Runs before the proxy starts (init container, templates/proxy.yaml).
set -eu
waited=0
tick() {
  if [ "$waited" -ge "$WAIT_SECONDS" ]; then
    echo "gave up after ${WAIT_SECONDS}s waiting for $1" >&2
    exit 1
  fi
  sleep 3
  waited=$((waited + 3))
}
until pg_isready -d "$TAMGA_DB_URL" -t 3 >/dev/null 2>&1; do tick "the database"; done
if [ -n "${LAST_MIGRATION:-}" ]; then
  until [ "$(psql -X -At -d "$TAMGA_DB_URL" -c "SELECT 1 FROM tamga_schema_migrations WHERE version = '$LAST_MIGRATION'" 2>/dev/null)" = "1" ]; do
    tick "migration $LAST_MIGRATION (see the migration Job)"
  done
fi
if [ -n "${REDIS_HOST:-}" ]; then
  until nc -z -w 3 "$REDIS_HOST" 6379 2>/dev/null; do tick "Redis"; done
fi
if [ -n "${CLASSIFIER_HOST:-}" ]; then
  until nc -z -w 3 "$CLASSIFIER_HOST" 50052 2>/dev/null; do tick "the classifier"; done
fi
echo "the services the proxy needs are ready"
