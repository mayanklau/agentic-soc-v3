# Agentic SOC Platform Makefile
# ==============================

.PHONY: help install dev test lint format clean docker-build docker-up docker-down docs

# Default target
help:
	@echo "Agentic SOC Platform - Development Commands"
	@echo "============================================"
	@echo ""
	@echo "Setup:"
	@echo "  make install     Install production dependencies"
	@echo "  make dev         Install development dependencies"
	@echo "  make setup       Full development setup"
	@echo ""
	@echo "Development:"
	@echo "  make run         Run the platform locally"
	@echo "  make test        Run all tests"
	@echo "  make test-unit   Run unit tests only"
	@echo "  make test-int    Run integration tests only"
	@echo "  make test-e2e    Run end-to-end tests only"
	@echo "  make lint        Run linters (ruff, mypy)"
	@echo "  make format      Format code (black, ruff)"
	@echo "  make check       Run all checks (lint + test)"
	@echo ""
	@echo "Docker:"
	@echo "  make docker-build    Build Docker images"
	@echo "  make docker-up       Start all services"
	@echo "  make docker-down     Stop all services"
	@echo "  make docker-logs     View service logs"
	@echo "  make docker-shell    Shell into API container"
	@echo ""
	@echo "Utilities:"
	@echo "  make clean       Clean build artifacts"
	@echo "  make docs        Build documentation"
	@echo "  make deps-check  Check for outdated dependencies"
	@echo ""

# =============================================================================
# Setup
# =============================================================================

install:
	pip install -e .

dev:
	pip install -e ".[dev]"

setup: dev
	pre-commit install
	@echo "Creating necessary directories..."
	mkdir -p models/pretrained models/fine_tuned data logs
	touch models/pretrained/.gitkeep models/fine_tuned/.gitkeep data/.gitkeep
	@echo "Development setup complete!"

# =============================================================================
# Development
# =============================================================================

run:
	uvicorn src.api.app:app --reload --host 0.0.0.0 --port 8000

run-worker:
	celery -A src.workers.celery_app worker --loglevel=info

# =============================================================================
# Testing
# =============================================================================

test:
	pytest tests/ -v --cov=src --cov-report=term-missing --cov-report=html

test-unit:
	pytest tests/unit/ -v --cov=src --cov-report=term-missing

test-int:
	pytest tests/integration/ -v

test-e2e:
	pytest tests/e2e/ -v

test-fast:
	pytest tests/unit/ -v -x --ff

test-coverage:
	pytest tests/ --cov=src --cov-report=html --cov-report=xml
	@echo "Coverage report generated in htmlcov/"

# =============================================================================
# Code Quality
# =============================================================================

lint:
	ruff check src/ tests/
	mypy src/ --ignore-missing-imports

lint-fix:
	ruff check src/ tests/ --fix

format:
	black src/ tests/
	ruff check src/ tests/ --fix

check: lint test
	@echo "All checks passed!"

# =============================================================================
# Docker
# =============================================================================

docker-build:
	cd docker && docker compose build

docker-up:
	cd docker && docker compose up -d

docker-down:
	cd docker && docker compose down

docker-logs:
	cd docker && docker compose logs -f

docker-shell:
	cd docker && docker compose exec soc-api /bin/bash

docker-restart:
	cd docker && docker compose restart

docker-clean:
	cd docker && docker compose down -v --rmi local

# Deploy commands (using deploy.sh script)
deploy-init:
	./scripts/deploy.sh init

deploy-start:
	./scripts/deploy.sh start -d

deploy-stop:
	./scripts/deploy.sh stop

deploy-status:
	./scripts/deploy.sh status

deploy-health:
	./scripts/deploy.sh health

deploy-backup:
	./scripts/deploy.sh backup

# =============================================================================
# Documentation
# =============================================================================

docs:
	@echo "Documentation is in README.md and docs/ directory"

docs-serve:
	@echo "Starting documentation server..."
	cd docs && python -m http.server 8080

# =============================================================================
# Utilities
# =============================================================================

clean:
	rm -rf build/
	rm -rf dist/
	rm -rf *.egg-info/
	rm -rf .pytest_cache/
	rm -rf .mypy_cache/
	rm -rf .ruff_cache/
	rm -rf htmlcov/
	rm -rf .coverage
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete
	find . -type f -name "*.pyo" -delete

deps-check:
	pip list --outdated

deps-update:
	pip install --upgrade pip setuptools wheel
	pip install -e ".[dev]" --upgrade

# Security scan
security-scan:
	pip-audit
	bandit -r src/ -ll

# Generate requirements.txt from pyproject.toml
requirements:
	pip-compile pyproject.toml -o requirements.txt
	pip-compile pyproject.toml --extra dev -o requirements-dev.txt

# Database migrations (if using alembic)
db-migrate:
	alembic upgrade head

db-rollback:
	alembic downgrade -1

db-revision:
	alembic revision --autogenerate -m "$(msg)"

# =============================================================================
# CI/CD helpers
# =============================================================================

ci-lint:
	ruff check src/ tests/ --output-format=github
	mypy src/ --ignore-missing-imports

ci-test:
	pytest tests/ -v --junitxml=junit.xml --cov=src --cov-report=xml

ci-security:
	bandit -r src/ -f json -o bandit-report.json || true
	pip-audit --format json > pip-audit-report.json || true

# =============================================================================
# Release
# =============================================================================

version:
	@grep -m1 'version' pyproject.toml | cut -d'"' -f2

bump-patch:
	@echo "Bump patch version manually in pyproject.toml"

build-dist:
	python -m build

publish-test:
	twine upload --repository testpypi dist/*

publish:
	twine upload dist/*
