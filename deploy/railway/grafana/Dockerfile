# Grafana with datasources and the dashboard provisioned. Build context: repository root.
FROM grafana/grafana:11.4.0
COPY deploy/railway/grafana/datasources.yml /etc/grafana/provisioning/datasources/datasources.yml
COPY deploy/compose/grafana/provisioning/dashboards/dashboards.yml /etc/grafana/provisioning/dashboards/dashboards.yml
COPY deploy/compose/grafana/dashboards/ /var/lib/grafana/dashboards/
# Public demo: anyone may look, nobody may change anything without logging in.
ENV GF_AUTH_ANONYMOUS_ENABLED=true \
    GF_AUTH_ANONYMOUS_ORG_ROLE=Viewer \
    GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH=/var/lib/grafana/dashboards/llmsec.json \
    GF_SERVER_HTTP_ADDR=:: \
    GF_ANALYTICS_REPORTING_ENABLED=false
