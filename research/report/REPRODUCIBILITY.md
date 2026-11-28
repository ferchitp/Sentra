# Reproduce the report offline

The collection checkpoint is Sentra commit
`148fd8f39041d588cac59ca01243dfaf6688004b`. The
[pilot lock](../evaluation/pilot_lock.json) hashes the frozen manifest,
scoring protocol and implementation, runner, and analyzer code. The
[manifest](../datasets/held_out/pilot_manifest.json) records submitted-byte
hashes, upstream references and licenses, template and pair groups, and
separate benchmark and advisory label authority. The
[pilot plan](../datasets/held_out/pilot_plan.md) describes the acquisition
and collection procedure. The two workflows below have different purposes. Regenerating the presentation uses the sanitized scores. Independently recomputing those scores requires the original local captures and frozen implementation. Neither workflow reruns the experiment.

## Recompute the sanitized results

From the Sentra root, use the tested project Python environment. The
original local journal is required for this step. Its recorded SHA-256 is
`361cec69097966aa3e3ec7c5670aad7dd3b96a5617fdd2f5821a7c6ea21f1fd2`.

```sh
.venv/bin/python -m research.report.export_results \
  --journal backend/.runtime/sentra-12-case-pilot-v1.jsonl \
  --output /tmp/sentra-pilot-results.json
cmp /tmp/sentra-pilot-results.json research/report/pilot_results.json
```

The exporter checks the journal hash, frozen artifact hashes, case hashes,
checkpoint, event sequence, model and matcher versions, and case coverage.
It reprices reported usage with the frozen cost function, verifies the
reconstruction formula for every Hybrid timing, and recomputes both
score variants with the frozen scorer. The recomputed metrics and
latencies must match the saved summary. The public export contains case
IDs, aggregate and per-case score counts, occurrence hit indicators,
latency, token totals, and integer-nanodollar costs. Credentials, source
or evidence strings, raw reports and responses, request identifiers, and
journal and ledger contents remain private.

The [Markdown tables](README.md) present the same values, rounding the
displayed ratios and medians to three decimals. The JSON preserves the
computed numeric values and uses `null` for undefined ratios.

## Generate the five vector figures and the PDF

Use a Python environment with ReportLab 4.4.9 installed. The renderer
runs offline and only needs the Markdown and sanitized JSON. It embeds
the same vector drawings directly in the PDF. The results can be
regenerated from the repository copy without access to the journal. With the sanitized export alone, a reader can recreate the presentation and check consistency between the tables and figures. The export does not contain the original predictions needed for an independent scoring run.

```sh
python3 research/report/render_report.py \
  --results research/report/pilot_results.json \
  --output-dir /tmp/sentra-report
```

The command produces `figures/01-architecture.svg` through
`figures/05-cost.svg` and `sentra-research-report.pdf`. Compare the SVGs
and PDF against the report's numbered captions. For a layout review,
render the PDF to page images using Poppler or PDFium. The report uses
US Letter pages and links to the cited sources and frozen repository
artifacts.

Only the original collection used the model API. These report scripts
do not invoke either analyzer or require an API key.
