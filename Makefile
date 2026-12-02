.PHONY: help install test run-mock lint check docker-up docker-down

PYTHON := $(shell if [ -x .venv/bin/python ]; then echo .venv/bin/python; else echo python3; fi)
PYTEST := $(shell if [ -x .venv/bin/pytest ]; then echo .venv/bin/pytest; else echo "$(PYTHON) -m pytest"; fi)
AEGIS_CLI := $(shell if [ -x .venv/bin/aegis-llm ]; then echo .venv/bin/aegis-llm; else echo "$(PYTHON) -m aegis_llm.cli"; fi)
DOCKER_COMPOSE := $(shell docker compose version >/dev/null 2>&1 && echo "docker compose" || echo "docker-compose")

help:
	@echo "AegisLLM DevOps & Developer Targets:"
	@echo "  make install      Install package in editable mode"
	@echo "  make test         Run pytest suite"
	@echo "  make run-mock     Start proxy in mock mode on 0.0.0.0:8080"
	@echo "  make lint         Run syntax/bytecode and optional ruff checks"
	@echo "  make check        Run lint + test"
	@echo "  make docker-up    Build and start container via Docker Compose"
	@echo "  make docker-down  Stop Docker Compose stack"

install:
	$(PYTHON) -m pip install -e .

test:
	$(PYTEST) -v

run-mock:
	$(AEGIS_CLI) serve --mock --host 0.0.0.0 --port 8080

lint:
	$(PYTHON) -m compileall -q aegis_llm tests
	@if command -v ruff >/dev/null 2>&1; then ruff check aegis_llm tests; fi

check: lint test

docker-up:
	$(DOCKER_COMPOSE) up --build -d

docker-down:
	$(DOCKER_COMPOSE) down
