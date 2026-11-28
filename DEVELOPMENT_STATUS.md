# Sentra development checkpoint

Phases 1 through 6 are complete for the prototype. The FastAPI backend passed
offline tests and manual verification in Swagger. The React, TypeScript, and
Vite landing page and integrated scanner dashboard are approved.

Cinthia implemented `AnalysisModePicker.tsx` as a controlled radio group for
Bandit, LLM, and Hybrid. Review confirmed all five component tests and the
frontend build passed.

| Phase | Completed work |
|---|---|
| 1. Project setup | Repository layout, Python 3.11 virtual environment, and local Git ignore rules. |
| 2. Static analysis | Bandit runner, shared `Finding` dataclass, parser, and tests for scan outcomes. |
| 3. LLM analysis | OpenAI smoke test, standalone reviewer with a pinned model, versioned prompt, schema validation, evidence, safe diagnostics, and a persistent spending ledger. |
| 4. Hybrid engine | Independent analyzer execution, deterministic matching, preservation of original reports and metadata, partial failure handling, and a successful live demo. |
| 5. FastAPI backend | Pydantic contracts, scan dispatch, in-memory retry protection, concurrency limits, localhost endpoints, Swagger, and offline API integration tests. Manual Swagger checks passed for health and a Bandit-only scan. |
| 6. Frontend | Landing page at `/`, responsive scanner at `/scan`, local Bandit default, cloud consent, and readable results with engine comparisons. The dashboard completed a real local Bandit scan against FastAPI. |

The [research notes](research/evaluation/preliminary_live_scan.md) record the
standalone and hybrid demos and the manual FastAPI verification. Both analyzers
found the hardcoded password placeholder on line 1 in the earlier demos. The
hybrid run combined their reports into one shared finding.

## Phase 6 verification

- All 15 frontend tests and all 120 offline backend tests passed. The
  production frontend build passed. Cloud tests used mocked responses.
- The browser dashboard sent its synthetic example to the local FastAPI
  Bandit endpoint. The scan completed with one Bandit-only finding on line 2,
  CWE-259, LOW severity, and MEDIUM confidence. The dashboard reported
  0.645 seconds for Bandit and 0.653 seconds total for this demonstration.
- The private [GitHub checkpoint](https://github.com/ferchitp/Sentra/commit/13a8f879ec605e89eda5ac876070794a997c4ebe)
  was verified at `13a8f87` on `main`. It preserves the earlier checkpoints,
  including Cinthia's picker implementation.

## Next review

Phase 7 Stage 1 is ready for Cinthia's labeling exercise. Review the
[labeling guide](research/datasets/README.md) and annotate the
[four development cases](research/datasets/development/README.md) before
comparing labels. The held-out corpus and offline scorer are pending.
Cinthia will implement the exact CWE and line-span match predicate after
the next approval. The [README frontend instructions](README.md#run-the-local-frontend)
describe how to verify the dashboard locally with Bandit.

The virtual environment is local in `.venv/`. Keep the existing budget ledger
at `backend/.runtime/llm_budget.sqlite3` to preserve spending history. API keys,
the environment, and runtime records belong outside Git.

## Phase 6 frontend design direction

- Use a professional enterprise cybersecurity aesthetic. The palette is deep
  navy (`#101344`), ocean blue (`#123D70`), turquoise (`#00D6C9`), ice white
  (`#F4F7FB`), and white (`#FFFFFF`).
- Build a landing page with a strong hero section, alternating content sections,
  generous whitespace, and an explanation of the research question and method.
- Build a separate interactive security scanner dashboard for submissions and
  results.
- Use responsive layouts and accessible typography.
- Publish only observed, properly labeled research results. Keep preliminary
  demonstrations separate from formal evaluation.
- Give the landing sections distinct backgrounds in this order. Use deep navy,
  white, light turquoise, ocean blue, ice white, turquoise, and deep navy for
  the hero, technology, workflow, research, about, call to action, and footer.
- Require explicit consent before sending code to cloud analysis. Keep source
  in memory for the current scanner session and API credentials on the backend.
