# Build context: repository root.
FROM prom/prometheus:v3.0.1
COPY deploy/railway/prometheus/prometheus.yml /etc/prometheus/prometheus.yml
COPY deploy/compose/config/alerts.yml /etc/prometheus/alerts.yml
CMD ["--config.file=/etc/prometheus/prometheus.yml", "--storage.tsdb.path=/prometheus", "--storage.tsdb.retention.time=3d", "--web.listen-address=[::]:9090"]
