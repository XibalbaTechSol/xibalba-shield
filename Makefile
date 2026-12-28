.PHONY: help setup test e2e check check-pins lint

help: ## Show available targets
	@grep -E '^[a-zA-Z0-9-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-10s %s\n", $$1, $$2}'

setup: ## Install Python deps into .venv (system-site-packages for BCC/eBPF tests)
	uv venv --system-site-packages .venv
	uv pip install -e ".[dev]" --python .venv/bin/python

test: ## Run the pytest suite
	.venv/bin/python -m pytest

e2e: ## Run root-free e2e validation harness (live checks SKIP when absent)
	python3 scripts/e2e_validate.py

lint: ## Run Ruff (config: ruff.toml)
	.venv/bin/ruff check .

check: lint test e2e ## CI-equivalent local gate (lint + test suite + e2e harness)

check-pins: ## Verify shared dependency pins agree across this repo
	python3 scripts/check_pins.py
