# Developer entry points. `make help` lists them.
COMPOSE := docker compose -f deploy/compose/docker-compose.yml
DB_URL  := postgres://llmsec:llmsec@postgres:5432/llmsec?sslmode=disable

.DEFAULT_GOAL := help
.PHONY: help test test-go test-detector test-workers lint up up-stub down logs ps demo verify k8s-local k8s-full k8s-scale-test k8s-local-down \
        bench eval drift-sim audit-verify audit-checkpoint audit-prove fuzz dashboard k8s-render

help: ## Show this help
	@awk 'BEGIN{FS=":.*## "} /^[a-zA-Z0-9_-]+:.*## /{printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# --- tests -------------------------------------------------------------------
test: test-go test-detector test-workers ## Run every test suite

test-go: ## Gateway tests with the race detector
	cd gateway && go vet ./... && go test -race -count=1 ./...

test-detector: ## Detector tests (stub models, no downloads)
	cd detector && DETECTOR_STUB=1 uv run pytest -q -m "not slow"

test-workers: ## Worker tests (in-memory fakes)
	cd workers && uv run pytest -q -m "not slow"

lint: ## gofmt check
	@cd gateway && test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)

# --- local stack -------------------------------------------------------------
# If 5432 or 6379 are taken on your machine: POSTGRES_HOST_PORT=55432 REDIS_HOST_PORT=56379 make up
up: ## Build and start the full stack with real models (~8 GB RAM)
	$(COMPOSE) up -d --build
	@echo "gateway :8080  grafana :3000  jaeger :16686  prometheus :9090"

up-stub: ## Start the stack with stub detector models (fast, no downloads)
	DETECTOR_STUB=1 $(COMPOSE) up -d --build

down: ## Stop the stack and delete its volumes
	$(COMPOSE) down -v

logs: ## Follow application logs
	$(COMPOSE) logs -f gateway detector dispatcher scorer

ps: ## Show service status
	$(COMPOSE) ps

demo: ## Scripted walkthrough of every feature against the running stack
	scripts/demo.sh

verify: ## Drive traffic and check every component saw it (metrics, traces, ClickHouse, Qdrant, Grafana)
	python3 scripts/verify_stack.py

chaos: ## Stop and kill services one at a time and check the documented behaviour (run after up-stub)
	python3 scripts/chaos_test.py

soak: ## Steady load for 15 minutes, checking for leaks, backlog and lost events (run after up-stub)
	python3 scripts/soak_test.py

k8s-local: ## Apply the manifests to a throwaway kind cluster and smoke-test them
	scripts/k8s-local.sh

k8s-full: ## The whole system on kind (adds Kafka, ClickHouse, Qdrant, workers, metrics-server, KEDA)
	scripts/k8s-local.sh full

k8s-scale-test: ## Load the full cluster and watch the HPA and KEDA scale (run after k8s-full)
	scripts/k8s-scale-test.sh

k8s-local-down: ## Delete the kind cluster
	scripts/k8s-local.sh down

# --- measurements ------------------------------------------------------------
bench: ## Gateway overhead: direct vs through the gateway (native, no Docker)
	scripts/bench/overhead.sh 200 20

eval: ## Detector precision/recall/latency on public datasets (real models)
	cd detector && uv run python eval/run_eval.py

drift-sim: ## 20-turn session drift simulation
	cd workers && uv run python -m llmsec_workers.sim.drift_sim

# --- audit -------------------------------------------------------------------
audit-verify: ## Verify every tenant's audit chain
	$(COMPOSE) exec -e DATABASE_URL=$(DB_URL) gateway /usr/local/bin/auditctl verify

audit-checkpoint: ## Sign a Merkle tree head over every audit chain
	$(COMPOSE) exec -e DATABASE_URL=$(DB_URL) gateway /usr/local/bin/auditctl checkpoint

audit-prove: ## Prove one record is in the signed log: make audit-prove TENANT=acme SEQ=1
	$(COMPOSE) exec -T -e DATABASE_URL=$(DB_URL) gateway /usr/local/bin/auditctl prove -tenant $(TENANT) -seq $(SEQ) \
		| $(COMPOSE) exec -T gateway /usr/local/bin/auditctl verify-proof

fuzz: ## Fuzz the stream filter, PII vault and request parser (60 s)
	cd gateway && go test -run '^$$' -fuzz '^FuzzStreamFilter$$' -fuzztime 25s ./internal/guard
	cd gateway && go test -run '^$$' -fuzz '^FuzzVaultRedact$$' -fuzztime 10s ./internal/guard
	cd gateway && go test -run '^$$' -fuzz '^FuzzParseChatRequest$$' -fuzztime 25s ./internal/oai

# --- misc --------------------------------------------------------------------
dashboard: ## Regenerate the Grafana dashboard JSON
	python3 scripts/gen_dashboard.py > deploy/compose/grafana/dashboards/llmsec.json

k8s-render: ## Render the Kubernetes manifests
	kubectl kustomize deploy/k8s/overlays/production
