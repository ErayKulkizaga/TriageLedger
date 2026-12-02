.PHONY: install lint format typecheck test test-integration migrate run

install:
	python -m pip install --upgrade pip
	python -m pip install -e ".[dev]"

lint:
	ruff check .
	ruff format --check .

format:
	ruff check --fix .
	ruff format .

typecheck:
	pyright

test:
	pytest -v -m "not integration and not slow_llm"

test-integration:
	RUN_DB_INTEGRATION_TESTS=1 pytest -v

migrate:
	alembic upgrade head

run:
	uvicorn triageledger.main:app --reload --host 0.0.0.0 --port 8000
