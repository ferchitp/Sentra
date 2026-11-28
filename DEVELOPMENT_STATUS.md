# Sentra development checkpoint

Phases 1 through 5 are complete for the prototype. The FastAPI backend passed
offline tests and manual verification in Swagger. Phase 6 has started with the
React, TypeScript, and Vite scaffold.

| Phase | Completed work |
|---|---|
| 1. Project setup | Repository layout, Python 3.11 virtual environment, and local Git ignore rules. |
| 2. Static analysis | Bandit runner, shared `Finding` dataclass, parser, and tests for scan outcomes. |
| 3. LLM analysis | OpenAI smoke test, standalone reviewer with a pinned model, versioned prompt, schema validation, evidence, safe diagnostics, and a persistent spending ledger. |
| 4. Hybrid engine | Independent analyzer execution, deterministic matching, preservation of original reports and metadata, partial failure handling, and a successful live demo. |
| 5. FastAPI backend | Pydantic contracts, scan dispatch, in-memory retry protection, concurrency limits, localhost endpoints, Swagger, and offline API integration tests. Manual Swagger checks passed for health and a Bandit-only scan. |

The [research notes](research/evaluation/preliminary_live_scan.md) record the
standalone and hybrid demos and the manual FastAPI verification. Both analyzers
found the hardcoded password placeholder on line 1 in the earlier demos. The
hybrid run combined their reports into one shared finding.

## Next review

1. Open the existing workspace and run the offline suite using the
   [README restart instructions](README.md#resume-development).
2. Complete the mode picker exercise in
   `frontend/src/features/scanner/AnalysisModePicker.tsx`. The practice page
   starts in Bandit mode.
3. From `frontend/`, run `npm test` and `npm run build`. The picker tests
   expect the radio group supplied by the exercise.
4. Review the picker together before building the landing page and scanner
   dashboard or connecting to the backend.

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
