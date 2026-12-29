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

compose() {
  docker compose -p "$project" --env-file /dev/null \
    -f compose.yml -f - "$@" <<'YAML'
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
}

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

trap 'compose down --volumes' EXIT
compose build postgres
compose up -d --no-build server
check_counter 400
docker rm -f "$(compose ps -q server)"
compose up -d --no-build --no-deps server
check_counter 429
