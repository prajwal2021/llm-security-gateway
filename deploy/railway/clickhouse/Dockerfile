# ClickHouse with the schema baked in. Build context: repository root.
# The official image runs every file in /docker-entrypoint-initdb.d on first
# start against an empty data directory.
FROM clickhouse/clickhouse-server:24.8-alpine
COPY db/clickhouse/ /docker-entrypoint-initdb.d/
