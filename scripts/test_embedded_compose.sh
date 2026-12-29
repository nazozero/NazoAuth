#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

project="nazo-embedded-$(openssl rand -hex 8)"
export TEST_IMAGE="${1:?pass a locally built NazoAuth image}"
export NAZOAUTH_POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export NAZOAUTH_POSTGRES_LIFECYCLE_PASSWORD="$(openssl rand -hex 24)"
export NAZOAUTH_SIGNING_KEY_ENCRYPTION_KEY_ID=compose-test
export NAZOAUTH_SIGNING_KEY_ENCRYPTION_KEY="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
export NAZOAUTH_VALKEY_STATE_EPOCH=019c8ca2-30a6-7000-8000-00000000e105
export NAZOAUTH_BIND_ADDRESS=127.0.0.1 NAZOAUTH_PORT=0
unset NAZOAUTH_VALKEY_PASSWORD NAZOAUTH_PUBLIC_BASE_URL NAZOAUTH_TRANSPORT_MODE
unset NAZOAUTH_TRUSTED_PROXY_CIDRS NAZOAUTH_MTLS_CERTIFICATE_SOURCE

work=$(mktemp -d)
export NAZOAUTH_POSTGRES_VOLUME="${project}_pg19"
postgres_override=()
compose() {
  docker compose -p "$project" --env-file /dev/null \
    -f compose.yml -f "$work/test.yml" "${postgres_override[@]}" "$@"
}

cat >"$work/test.yml" <<'YAML'
x-app: &app
  image: ${TEST_IMAGE}
  pull_policy: never
  volumes:
    - ./.env.yaml.example:/app/.env.yaml:ro
services:
  migrate: *app
  tenant-bootstrap: *app
  server:
    <<: *app
    environment:
      UI_ENABLED: "false"
      TOKEN_RATE_LIMIT_MAX_REQUESTS: "1"
      RATE_LIMIT_WINDOW_SECONDS: "300"
YAML

cat >"$work/pg18.yml" <<'YAML'
services:
  postgres:
    image: docker.io/library/postgres:18.7@sha256:2ea8630df176ad090ec92136dee850397c5af8781e4bcf2e4162593691c61bbc
    volumes:
      - ./deploy/compose/initialize-postgres.sh:/docker-entrypoint-initdb.d/initialize-nazoauth-runtime.sh:ro
YAML

check_counter() {
  local origin status
  origin="http://$(compose port server 8000)"
  curl -fsS --retry 45 --retry-all-errors --retry-delay 1 --max-time 5 \
    -H 'Host: 127.0.0.1:8000' "$origin/health" >/dev/null
  # The token admission counter is incremented before the empty form is rejected.
  status=$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' \
    -H 'Host: 127.0.0.1:8000' --data '' "$origin/token")
  echo "POST /token returned $status (expected $1)"
  [[ $status == "$1" ]]
}

query_database() {
  compose exec -T postgres psql -XAtq -U nazoauth_lifecycle -d oauth -c "$1"
}
tenant_name="SELECT display_name FROM tenants WHERE slug = 'default'"

cleanup() {
  postgres_override=()
  compose down --volumes
  docker volume rm "$NAZOAUTH_POSTGRES_VOLUME"
  rm -rf "$work"
}
docker volume create "$NAZOAUTH_POSTGRES_VOLUME"
trap cleanup EXIT
compose build postgres

# Start from the previous image and the actual migrated application schema.
postgres_override=(-f "$work/pg18.yml")
compose up -d --no-build --wait postgres
compose run --rm -T --no-deps runtime-init
compose run --rm -T --no-deps migrate
query_database "UPDATE tenants SET display_name = 'from-18' WHERE slug = 'default'"
compose exec -T postgres pg_dump -Fc -U nazoauth_lifecycle -d oauth >"$work/oauth.dump"
compose down

# The upstream entrypoint must reject a major mismatch before initializing 19.
postgres_override=()
if compose up -d --no-build --wait --wait-timeout 30 postgres; then
  echo "PostgreSQL 19 accepted the old cluster" >&2
  exit 1
fi
compose logs postgres >"$work/refusal.log"
grep -F /var/lib/postgresql/18/docker "$work/refusal.log"
compose down

postgres_override=(-f compose.postgres-volume.yml)
compose up -d --no-build --wait postgres
compose exec -T postgres pg_restore --single-transaction -U nazoauth_lifecycle -d oauth <"$work/oauth.dump"
[[ $(query_database "$tenant_name") == from-18 ]]
compose up -d --no-build server
check_counter 400
docker rm -f "$(compose ps -q server)"
compose up -d --no-build --no-deps server
check_counter 429

# A write to 19 must not change the preserved 18 volume.
query_database "UPDATE tenants SET display_name = 'on-19' WHERE slug = 'default'"
[[ $(query_database "$tenant_name") == on-19 ]]
compose down
postgres_override=(-f "$work/pg18.yml")
compose up -d --no-build --wait postgres
[[ $(query_database "$tenant_name") == from-18 ]]
