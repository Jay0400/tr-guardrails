#!/bin/sh
# Creates the two least-privilege application roles before schema.sql runs.
# Passwords come from the container environment (see docker-compose.yml / .env).
set -eu

: "${TR_APP_PASSWORD:?TR_APP_PASSWORD must be set}"
: "${GW_APP_PASSWORD:?GW_APP_PASSWORD must be set}"

psql -v ON_ERROR_STOP=1 \
     --username "$POSTGRES_USER" \
     --dbname "$POSTGRES_DB" \
     -v tr_pw="$TR_APP_PASSWORD" \
     -v gw_pw="$GW_APP_PASSWORD" <<'EOSQL'
CREATE ROLE tr_app LOGIN PASSWORD :'tr_pw';
CREATE ROLE gw_app LOGIN PASSWORD :'gw_pw';
EOSQL
