# Sentra development checkpoint

Phases 1 through 4 are complete for the prototype. Development is paused at the
start of Phase 5, the FastAPI backend.

| Phase | Completed work |
|---|---|
| 1. Project setup | Repository layout, Python 3.11 virtual environment, and local Git ignore rules. |
| 2. Static analysis | Bandit runner, shared `Finding` dataclass, parser, and tests for scan outcomes. |
| 3. LLM analysis | OpenAI smoke test, standalone reviewer with a pinned model, versioned prompt, schema validation, evidence, safe diagnostics, and a persistent spending ledger. |
| 4. Hybrid engine | Independent analyzer execution, deterministic matching, preservation of original reports and metadata, partial failure handling, and a successful live demo. |

The [research notes](research/evaluation/preliminary_live_scan.md) record the
standalone and hybrid demos. Both found the hardcoded password placeholder on
line 1. The hybrid run combined their reports into one shared finding.

## Resume at Phase 5

1. Open the existing workspace and run the offline suite using the
   [README restart instructions](README.md#resume-development).
2. Review `backend/app/analyzers/hybrid_analyzer.py`, especially
   `analyze_python_source` and `HybridResult`. This is the entry point the
   API will wrap.
3. Together, design the first FastAPI endpoint's request and response contract.
   Decide how to represent the source size limit, the three analysis modes,
   findings, and complete, partial, or failed outcomes.
4. After approving that contract, start with the minimal FastAPI app and offline
   endpoint tests using injected analyzers.

The virtual environment is local in `.venv/`. Keep the existing budget ledger
at `backend/.runtime/llm_budget.sqlite3` to preserve spending history. API keys,
the environment, and runtime records belong outside Git.
