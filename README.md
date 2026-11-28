# Sentra

Sentra is a research project that combines traditional static analysis and large language models to detect potential vulnerabilities in Python code.

## Public portfolio

[Sentra](https://sentra-lab.pages.dev/) is hosted on Cloudflare Pages Free.
It includes the [research overview](https://sentra-lab.pages.dev/research/),
the [research report (PDF)](https://sentra-lab.pages.dev/research/sentra-research-report.pdf),
and a [static scanner demonstration](https://sentra-lab.pages.dev/scan/)
with precomputed synthetic examples. The live scanner runs locally.

From the repository root, run `npm --prefix frontend ci` and
`npm --prefix frontend run build:portfolio`. Publish only
`frontend/dist-portfolio` through [Cloudflare Pages Direct Upload](frontend/portfolio/DEPLOYMENT.md).

## Research question

Can combining LLM-based code analysis with traditional static analysis improve software vulnerability detection compared to either approach independently?

## Exploratory research results

In a frozen 12-case pilot, Hybrid combined complementary detections and
achieved scoped F1 of 0.600 on ten OWASP cases, compared with 0.333 for Bandit
and 0.444 for the LLM. No shared Hybrid matches occurred. All three modes
missed both labeled CWE-208 occurrences in the affected OAuthLib excerpt.
The results describe this small exploratory sample.
[Research report](research/report/README.md) ·
[PDF](research/report/sentra-research-report.pdf) ·
[Sanitized results](research/report/pilot_results.json)

## Project layout

- `backend/app/` will contain the FastAPI application and coordinate analysis requests.
- `backend/app/analyzers/` contains the standalone Bandit and LLM analyzers and the hybrid engine.
- `backend/tests/` contains the offline regression suite.
- `frontend/` will contain the React and TypeScript interface, built with Vite and Tailwind CSS.
- `research/datasets/` will document dataset sources, versions, and labels.
- `research/evaluation/` contains the frozen pilot runner, scoring protocol, and earlier [scan demonstrations](research/evaluation/preliminary_live_scan.md).

## Resume development

1. Open the existing Sentra folder in VS Code and open a terminal at the project root.
2. Use the existing Python environment and run the offline regression suite.

   ```bash
   .venv/bin/python --version
   .venv/bin/python -m unittest discover -s backend/tests -v
   ```

3. Read [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) for the current checkpoint.

## Run the local API

From the project root, start the single-worker backend on loopback:

```bash
.venv/bin/python -m backend.app.main
```

Open [Swagger UI](http://127.0.0.1:8000/docs) or check
[backend health](http://127.0.0.1:8000/health). Use `bandit` for a local scan.
`llm` and `hybrid` require an `Idempotency-Key` header and can incur API
charges. Reuse the same key when retrying the same submission.

Phase 5 is complete. A manual Swagger check returned HTTP 200 for both health
and a Bandit-only scan. The scan completed with one CWE-259 finding. See the
[manual verification record](research/evaluation/preliminary_live_scan.md#manual-fastapi-verification).
## Run the local frontend

With the local API running, start Vite from the project root:

```bash
npm --prefix frontend ci
npm --prefix frontend run dev
```

Open the [landing page](http://127.0.0.1:5173/) or the
[scanner dashboard](http://127.0.0.1:5173/scan). To verify the integration
locally, leave Bandit selected, load the synthetic example, and analyze it.
LLM and Hybrid require explicit cloud consent before the browser submits the
source. Frontend tests use mocked responses.

```bash
npm --prefix frontend test
npm --prefix frontend run build
```

The offline suite runs Bandit locally and uses mocked LLM responses. For an
approved live scan, set `OPENAI_API_KEY` privately in the current terminal.
Terminal exports expire when that session closes. The existing `.venv` uses
the dependencies pinned in `backend/requirements.txt`.

## Project boundaries

- Treat submitted Python code as data and never execute it.
- Keep API keys and credentials out of version control.
- Report experimental results only after running and documenting the evaluation.

## Local LLM spending guard

The budget module defaults to $8 USD and stores reservations and reconciled costs
in `backend/.runtime/llm_budget.sqlite3`. All reviewer processes should use the
same ledger path and configured limit. Keep the ledger across restarts. A missing
ledger at startup starts a new accounting history.

This is a local estimated spending guard. OpenAI does not enforce this limit.
The guard covers only requests that reserve against this ledger. Input estimates
include source, instructions, response schema, and framing headroom. Actual
usage can differ, and unknown usage keeps its reservation outstanding.
