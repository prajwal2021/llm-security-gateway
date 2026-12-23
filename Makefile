# Developer entry points. `make help` lists them.
COMPOSE := docker compose -f deploy/compose/docker-compose.yml
DB_URL  := postgres://llmsec:llmsec@postgres:5432/llmsec?sslmode=disable

.DEFAULT_GOAL := help
.PHONY: help test test-go test-detector test-workers lint up up-stub down logs ps demo \
        bench eval drift-sim audit-verify audit-checkpoint dashboard k8s-render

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

audit-checkpoint: ## Sign the current head of every audit chain
	$(COMPOSE) exec -e DATABASE_URL=$(DB_URL) gateway /usr/local/bin/auditctl checkpoint

# --- misc --------------------------------------------------------------------
dashboard: ## Regenerate the Grafana dashboard JSON
	python3 scripts/gen_dashboard.py > deploy/compose/grafana/dashboards/llmsec.json

k8s-render: ## Render the Kubernetes manifests
	kubectl kustomize deploy/k8s/overlays/production
