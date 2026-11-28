# Sentra

Sentra is an independent undergraduate research project that compares Bandit, an LLM reviewer, and a combination of both for finding potential vulnerabilities in Python source. The prototype includes a local scanner, a frozen evaluation workflow, and a public portfolio.

[Public website](https://sentra-lab.pages.dev/) · [Scanner demo](https://sentra-lab.pages.dev/scan/) · [Research overview](https://sentra-lab.pages.dev/research/) · [Research report (PDF)](research/report/sentra-research-report.pdf)

## Research at a glance

**Question.** Can combining LLM-based review with traditional static analysis improve vulnerability detection compared with either approach alone?

The frozen exploratory pilot used 12 cases: ten OWASP BenchmarkPython cases and an independently verified vulnerable/fixed OAuthLib pair. Bandit and the pinned LLM reviewer each ran once per case. The Hybrid results were reconstructed from their captured outputs using a deterministic matcher. On the OWASP stratum, scoped F1 was **0.333 for Bandit, 0.444 for the LLM, and 0.600 for Hybrid**. Complementary detections explain the improvement on this sample. The matcher produced zero shared findings. All three modes missed both labeled CWE-208 occurrences in the affected OAuthLib excerpt.

Public benchmark exposure, correlated templates, scoped negatives, one model pass per case, and limited real-world coverage constrain what these results establish. See the [full report](research/report/README.md), [scoring protocol](research/evaluation/protocol.md), [dataset manifest](research/datasets/held_out/pilot_manifest.json), and [sanitized results](research/report/pilot_results.json).

## Architecture

![Sentra system architecture showing the independent Bandit and LLM analyzers and their Hybrid output](research/report/figures/01-architecture.svg)

- **Local interface.** React, TypeScript, and Vite render the scanner. FastAPI validates source up to 16 KiB, dispatches work, and returns structured findings and metadata.
- **Independent analyzers.** Bandit inspects Python syntax without executing the submitted code. With explicit consent, the OpenAI reviewer reads the same source and returns candidates with line references and verbatim evidence. Sentra validates those candidates against the submission.
- **Hybrid results.** The deterministic matcher compares original reports using versioned CWE relationships and line locations. Original evidence, severity, confidence, and failure status remain available for comparison.
- **Public portfolio.** Cloudflare Pages serves a separate static build with synthetic, precomputed findings. It has no live scanner endpoint, backend dependency, or paid API access.

See [development history and contributions](DEVELOPMENT_STATUS.md), the [architecture figure](research/report/figures/01-architecture.svg), and [deployment instructions](frontend/portfolio/DEPLOYMENT.md).

## Set up a fresh clone

Use Git, Python 3.11, and Node.js 24.21.0. These commands assume a macOS or Linux shell. The frozen pilot used Python 3.11.2. The current offline workflow also supports patched Python 3.11 releases.

```sh
git clone https://github.com/ferchitp/Sentra.git
cd Sentra
python3.11 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements-toolchain.txt
.venv/bin/python -m pip install -r backend/requirements.txt
.venv/bin/python -m pip check
npm --prefix frontend ci
```

The first requirements file updates the packaging tools. The second contains the unchanged frozen analyzer dependencies.

### Run a local Bandit scan

Start the single-worker API from the repository root:

```sh
.venv/bin/python -m backend.app.main
```

In another terminal, run `npm --prefix frontend run dev`. Open the [local scanner](http://127.0.0.1:5173/scan), leave Bandit selected, and load the synthetic example. The [API documentation](http://127.0.0.1:8000/docs) describes the request and response fields.

Bandit, the static portfolio, and all regression tests run without a model key. The optional local LLM and Hybrid modes send source to OpenAI and can incur costs. Keep `OPENAI_API_KEY` in your local environment and use these modes only with authorization to share the source. The local estimated spending guard defaults to $8 and stores accounting records under `backend/.runtime/`. Keep its ledger across restarts. OpenAI does not enforce Sentra's local estimate.

### Run the offline checks

```sh
env -u OPENAI_API_KEY .venv/bin/python -m unittest discover -s backend/tests -v
env -u OPENAI_API_KEY .venv/bin/python -m unittest discover -s research/evaluation/tests -v
npm --prefix frontend test
npm --prefix frontend run build
npm --prefix frontend run build:portfolio
```

The default research suite skips the two tests that compare vendored inputs and metadata against upstream Git objects. See [reproducibility instructions](research/report/REPRODUCIBILITY.md) to enable them. To preview the static portfolio without FastAPI, run `npm --prefix frontend run preview:portfolio` and open [the local preview](http://127.0.0.1:4173/).

## Reproduce the research artifacts

The [offline reproducibility guide](research/report/REPRODUCIBILITY.md) covers regenerating the report and figures from sanitized results, checking pinned source provenance, and independently recomputing scores from the original private journal. A fresh clone has what it needs to regenerate the presentation. The original journal and ledger remain private.

## License and security

Sentra's original implementation is available under [Apache-2.0](LICENSE). See [licensing scope](LICENSING.md) for research and branding terms, [third-party notices](THIRD_PARTY_NOTICES.md) for upstream terms, and the [security policy](SECURITY.md) for private reporting.
