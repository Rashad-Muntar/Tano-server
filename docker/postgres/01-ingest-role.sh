#!/bin/sh
set -eu

# Windows PowerShell writes CRLF secret files by default.
export TANO_INGEST_PASSWORD="$(tr -d '\r' < /run/secrets/ingest_password)"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv ingest_password TANO_INGEST_PASSWORD
CREATE ROLE tano_ingest LOGIN PASSWORD :'ingest_password';
REVOKE CONNECT ON DATABASE tano FROM PUBLIC;
GRANT CONNECT ON DATABASE tano TO tano_ingest;
SQL
unset TANO_INGEST_PASSWORD
