.PHONY: install lint format typecheck test test-integration migrate run run-outbox-worker run-mcp seed-demo eval-risk eval-graph eval-rag eval-agent eval-arena eval-arena-gemini eval-ablation-gemini bench-ledger bench-http bench-sanctions demo-workbench

install:
	python -m pip install --upgrade pip
	python -m pip install -e ".[dev]"

lint:
	ruff check .
	ruff check --select S src/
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

eval-risk:
	python -m triageledger.risk.cli --output evals/results/ml_benchmark.json

eval-graph:
	python -m triageledger.data.public_aml --output evals/results/graph_ablation.json

eval-rag:
	python -m triageledger.rag.cli --output evals/results/rag_ablation.json

eval-agent:
	python -m triageledger.agent.cli --output evals/results/agent_eval.json

eval-arena:
	python -m triageledger.agent.arena --output evals/results/llm_arena.json

eval-arena-gemini:
	python -m triageledger.agent.arena --delay-ms 4200 --provider "gemini=https://generativelanguage.googleapis.com/v1beta/openai|gemini-2.5-flash|GEMINI_API_KEY|0.0" --output evals/results/llm_arena_gemini.json

eval-ablation-gemini:
	python -m triageledger.agent.ablation --mode live --model gemini-3.1-flash-lite --delay-ms 800 --output evals/results/guardrail_ablation.json

run-outbox-worker:
	python -m triageledger.ledger.outbox_worker --poll-interval-ms 500 --batch-size 50

run-mcp:
	python -m triageledger.agent.mcp_server

bench-ledger:
	python -m benchmarks.bench_hot_account --output benchmarks/results/hot_account.json

bench-http:
	python -m benchmarks.bench_http_load --concurrency 20 --requests 600 --output benchmarks/results/http_load_benchmark.json

bench-sanctions:
	python -m benchmarks.bench_sanctions_scale

demo-workbench:
	python -m triageledger.demo.workbench --output benchmarks/results/e2e_observability.json

seed-demo:
	python -m triageledger.demo.seed
