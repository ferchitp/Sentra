# Sentra: An Exploratory Evaluation of Hybrid Python Vulnerability Detection Using Static Analysis and Large Language Models

**Cinthia Terceros Perez**  
Department of Computer Science  
Virginia Tech  
Undergraduate Student Researcher

November 2026 · Independent student research. This project received no official Virginia Tech sponsorship and did not undergo peer review.

## Abstract

I used Sentra to compare three ways of reviewing Python code for vulnerabilities: a rule-based scanner, a large language model (LLM), and a Hybrid mode that combines their reports. I ran Bandit and the LLM reviewer once on each of 12 held-out inputs and derived Hybrid from those same captures. The dataset included ten OWASP benchmark cases and two excerpts from one source-verified OAuthLib advisory pair. Under the frozen scoring rules, OWASP F1 was 0.333 for Bandit, 0.444 for the LLM, and 0.600 for Hybrid. Hybrid detected three of the five OWASP findings and produced two scoped false positives. The engines contributed different detections, and the matcher produced zero shared entries. All modes missed both CWE-208 occurrences in the affected OAuthLib excerpt. Every scan completed. The 12 model requests cost $0.01555425 based on reported usage. The findings describe a small exploratory pilot.

**Keywords** Python security, static analysis, large language models, Common Weakness Enumeration, hybrid detection, reproducibility.

## 1. Introduction and motivation

A scanner's report can be difficult to act on if its explanation, weakness identifier, and cited line point to different problems. This matters in Sentra because Bandit and the LLM can describe similar code using different CWEs or source locations. I wanted the comparison to preserve those differences so I could see which reports met the same ground-truth criteria and which needed closer review.

This study had three objectives. First, compare the three modes on identical Python inputs using the same labels and scoring rules. Second, trace each Hybrid detection to its original analyzer and examine disagreements, missed findings, and false positives. Third, measure the workload of the pilot through per-case latency, token usage, and API cost, and document how the results can be checked offline.

## 2. Research question and hypothesis

**Research question.** Can combining LLM-based code analysis with traditional static analysis improve software vulnerability detection compared with either approach independently?

**Hypothesis.** If Bandit and the LLM detect different labeled weaknesses, combining their reports can improve finding-level recall and F1. The gain depends on how many extra false positives the combined output introduces. I compare the observed results descriptively within each dataset group.

## 3. Background

Bandit parses Python into an abstract syntax tree (AST), which represents structures such as calls, arguments, and expressions. It applies security checks to relevant nodes without running the submitted program. The model reviewer uses a different approach. It reads the submitted source through the Responses API and returns fields constrained by a structured output schema. Sentra checks whether its quoted evidence appears at the reported source line. The check confirms that the evidence exists in the input. The vulnerability claim still needs to be evaluated. CWE identifiers provide a common vocabulary for comparing reports. [1–3]

Sentra's Hybrid matcher looks for unambiguous one-to-one correspondences between the two outputs. It prioritizes exact identifiers and considers a limited set of related CWEs. A shared entry preserves both original reports, including their severity and confidence. Unmatched reports stay in the output.

### Related work

Lipp, Banescu, and Pretschner evaluated static analyzers on documented vulnerabilities in C projects. Combining the analyzers reduced misses in their study and increased the number of flagged functions. Ullah and colleagues evaluated LLMs across C and Python scenarios in SecLLMHolmes and found that outputs could vary across runs or change after small source edits. These studies motivate reporting both missed findings and the cost of reviewing more alerts. Their results use different datasets and cannot serve as numerical baselines for Sentra. [10, 11]

Li, Dutta, and Naik's IRIS uses LLMs to infer taint specifications and help static analysis reason across Java repositories. Sentra studies a narrower point of combination. Bandit and the model review Python independently, and the matcher works with the reports they already produced. This lets me trace which tool contributed each detected occurrence and hold the model response fixed across modes. [12]

## 4. Sentra system architecture

![Figure 1. Sentra system architecture](figures/01-architecture.svg)

**Figure 1.** Each analyzer runs once per input. Hybrid is derived locally, and frozen labels enter only at scoring.


Sentra's React interface sends Python text to a FastAPI backend. The backend supports Bandit-only, LLM-only, and Hybrid modes. Before the interactive scanner sends code to the cloud, it asks for the user's consent. The model reviewer places numbered source in a separate input from its versioned instructions, validates the structured response, and accounts for usage in a persistent local spending guard. Neither analyzer executes the submitted Python.

The pilot runner calls the same analyzer implementations directly. It records one result for each engine, including outcome and timing, and passes successful findings to the existing Hybrid matcher. It saves original reports separately from the scoped scores. In this design, a failed scan cannot be counted as a successful scan with no findings.

## 5. Dataset construction, provenance, and labeling

The 12 held-out inputs include six positive cases and six scoped negatives. Ten complete files come from OWASP BenchmarkPython at revision `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`. I used the pinned expected-results CSV for benchmark dispositions and CWEs, then reviewed the source to confirm the inclusive spans. Template variants share group IDs because the underlying patterns are related. The manifest keeps hashes and upstream references for these GPL-3.0-only files. [4]

The other two inputs form one OAuthLib vulnerable/fixed pair for CVE-2026-49265, which is classified as CWE-208. The affected 3.3.1 excerpt is pinned to `a2779c65b3e961f1b49c05a2417c0ae819f3f8c4`, and the fixed 4.0.0 excerpt to `145a9a4690cb4d9de30d15fcc2984e34c49df741`. Both include the complete plain and S256 comparison helpers and start at original line 1, so the line numbers in the excerpts match the upstream files. I treated the affected excerpt as one case with two findings, at 47–49 and 61. The fixed excerpt is negative for those two comparisons. The manifest records original-file and excerpt hashes, and the archived excerpts include the BSD-3-Clause license alongside them. The advisory gives the context for the timing weakness and qualifies its remote exploitability. [5, 6]

I labeled four practice cases before reviewing the proposed held-out labels against the pinned sources and upstream evidence. During that review I noted missing session context for the cookie positive, checked which Secure flag the negative actually used, traced the session and redirect data flows, and identified the equality operator on line 49 of the OAuthLib S256 helper. This was a manual review by one researcher with access to benchmark and advisory evidence. There was no blinded multi-rater study or inter-rater agreement measure. The practice cases stayed out of the pilot.

**Table 1.** Frozen dataset by label authority and grouping. Positive cases and labeled occurrences differ for the affected OAuthLib excerpt.

| Authority | CWE | Group | Positive | Scoped negative | Occurrences |
|---|---|---|---:|---:|---:|
| OWASP benchmark | 330 | weakrand-00 | 1 | 1 | 1 |
| OWASP benchmark | 501 | trustbound-00 | 2 | 2 | 2 |
| OWASP benchmark | 601 | redirect-00 | 1 | 1 | 1 |
| OWASP benchmark | 614 | securecookie-00 | 1 | 1 | 1 |
| Advisory and source | 208 | OAuthLib CVE-2026-49265 | 1 | 1 | 2 |
| **Total** | | **Five groups** | **6** | **6** | **7** |

## 6. Experimental methodology and reproducibility

The experiment ran at Sentra checkpoint `148fd8f39041d588cac59ca01243dfaf6688004b`. The pilot lock contains SHA-256 hashes of the manifest, scoring protocol and implementation, runner, and analyzer code. The run used Python 3.11.2, Bandit 1.9.4, OpenAI SDK 3.60.0, and model snapshot `gpt-5.4-mini-2026-03-17`. The prompt, matcher, and CWE relationship rules were each pinned to version 1.0.0. Model requests had a 1,024-token output limit, a 30-second timeout, and zero automatic retries. The source limit was 16 KiB. [7, 8]

The runner processed cases in ascending case-ID order. It ran Bandit first, then the LLM reviewer. The request did not include the expected labels, case ID, or advisory metadata. Hybrid reused these captures locally, so the complete comparison used 12 Bandit scans and 12 API requests. Every case completed in all modes. The protocol scores the intersection of completed cases within each label group and tracks partial and failed scans separately. [8]

A prediction matches exactly when its CWE agrees with the label and its reported line falls inside the inclusive span. Related scoring also accepts direct CWE relationships in the frozen table and uses the same span rule. Maximum-cardinality one-to-one assignment lets each prediction and labeled occurrence match at most once. Either original report in a shared Hybrid entry can supply a match. The CWE and line must come from that same report. [8]

The frozen scope includes the admitted CWE families, their direct relationships in the table, and alerts without a CWE. Precision is TP divided by TP plus FP. Recall is TP divided by TP plus FN. F1 is 2TP divided by 2TP plus FP plus FN. The scoped case false-positive rate (FPR) is the fraction of completed scoped negative cases with at least one in-scope alert. If a denominator is zero, the metric is undefined.

There are two levels of offline reproduction. The [sanitized results](pilot_results.json) contain the derived numbers needed to recreate the report tables and vector figures, and the renderer builds the PDF from them and this manuscript. That workflow reproduces the presentation from already-scored data. To independently recompute the full scores, a reviewer needs the original local journal and frozen Sentra code. The exporter checks their hashes, rebuilds the scores from the captured predictions, and verifies the results against the saved summary. The private journal is not distributed with the report. The [offline guide](REPRODUCIBILITY.md) gives the commands for both workflows. Neither requires a new scan or API call.

## 7. Experimental results

All 12 Bandit scans and 12 LLM reviews succeeded. Hybrid completed all 12 cases, with no partial or failed outcomes. Exact and related-CWE scores agreed in every mode, so Tables 2 and 3 show one row per mode.

**Table 2.** OWASP results under both scoring modes. Each mode covers ten cases and five labeled occurrences. Scoped negative-case denominators are five.

| Mode | TP | FP | FN | Precision | Recall | F1 | Case FPR | Coverage |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Bandit | 1 | 0 | 4 | 1.000 | 0.200 | 0.333 | 0/5 | 10/10 |
| LLM | 2 | 2 | 3 | 0.500 | 0.400 | 0.444 | 1/5 | 10/10 |
| Hybrid | 3 | 2 | 2 | 0.600 | 0.600 | 0.600 | 1/5 | 10/10 |

![Figure 2. OWASP precision, recall, and F1](figures/02-owasp-metrics.svg)

**Figure 2.** OWASP finding-level metrics. Bandit precision of 1.000 is based on one scored prediction.

**Table 3.** OAuthLib pair under both scoring modes. The affected case contains both labeled occurrences. The fixed case is the only scoped negative.

| Mode | TP | FP | FN | Precision | Recall | F1 | Case FPR | Coverage |
|---|---:|---:|---:|---|---:|---:|---:|---:|
| Bandit | 0 | 0 | 2 | Undefined | 0.000 | 0.000 | 0/1 | 2/2 |
| LLM | 0 | 0 | 2 | Undefined | 0.000 | 0.000 | 0/1 | 2/2 |
| Hybrid | 0 | 0 | 2 | Undefined | 0.000 | 0.000 | 0/1 | 2/2 |

Neither engine reported a finding in either OAuthLib excerpt. Each mode therefore missed two labeled occurrences in the affected excerpt and raised no alert in the fixed excerpt. Precision is undefined because there were no predictions.

![Figure 3. Detection matrix for all seven labeled occurrences](figures/03-detection-matrix.svg)

**Figure 3.** Each row is a labeled occurrence. “Hit” credits a prediction under the frozen exact rules. “Miss” means no scored match. The related-CWE matrix was identical.

## 8. Complementary detections and analyzer disagreements

Bandit detected the weak random value in OWASP 00114. The LLM detected the disabled cookie flag in 00064 and the unvalidated redirect in 00258. Hybrid kept all three detections. Compared with the LLM alone, Hybrid added one true positive and kept the same two scoped false positives. Compared with Bandit, it added two true positives and two false positives.

The raw Hybrid result contained one Bandit-only entry, 14 LLM-only entries, and zero shared entries. On 00114, both engines pointed to weak randomness at line 47, but the Bandit report used CWE-330 and the LLM report used CWE-338. The frozen table does not link those two identifiers. Both entries remained in Hybrid, and only the Bandit finding matched the benchmark label. Complementary detections explain the score improvement. No deduplicated finding contributed to it.

## 9. False positives and false negatives

Bandit returned one raw report and the LLM returned 14. Four LLM reports entered the scoped evaluation. Two matched a label, and two counted as false positives. The other ten stayed in the audit record and did not enter the metric denominators. Their exclusion means the pilot does not decide whether each claim is correct. An alert without a CWE stays in scope, which is why the extra cookie-path report counted as a false positive.

**Table 4.** Case-level interpretation of recorded findings. OWASP IDs use their numeric suffixes. “Out of scope” indicates exclusion under the frozen CWE scope.

| Case | Observation |
|---|---|
| OWASP 00064 | LLM matched CWE-614 at line 64 and added an in-scope cookie-path FP with missing CWE. Bandit missed the label. |
| OWASP 00070 | LLM raised an out-of-scope CWE-807 alert. The session write reads a constant. |
| OWASP 00072 | Both modes missed the CWE-501 label. LLM described a session-key issue under CWE-472 at line 39 rather than the labeled write at 49. |
| OWASP 00114 | Bandit matched CWE-330 at line 47. The LLM's same-line CWE-338 and a separate CWE-79 report were out of scope. |
| OWASP 00128 | LLM raised an out-of-scope CWE-345 alert about randomness. The reviewed source uses `secrets`. |
| OWASP 00258 | LLM matched CWE-601 at line 40. Bandit returned no finding. |
| OWASP 00259 | LLM raised a scored CWE-601 FP at line 38. The constant condition fixes the destination. |
| OWASP 00415 | LLM raised an out-of-scope CWE-565 alert. The reviewed setter enables the Secure flag. |
| OWASP 00497 | LLM reported two aspects of the flow, including CWE-20 at the correct write line 43. Neither report matched the frozen CWE-501 label. |
| OWASP 00498 | The LLM's out-of-scope CWE-807 alert conflicted with the reviewed constant flow into the session write. |
| OAuthLib 3.3.1 | Both engines missed both labeled comparisons. Hybrid retained the two false negatives. |
| OAuthLib 4.0.0 | All modes completed without findings. This result is scoped to the two reviewed comparisons. |

Hybrid missed both OWASP trust-boundary labels. On 00072, the LLM pointed to the input rather than the labeled write and used a different CWE. On 00497, one alert reached the correct write line with a different CWE. Both cases illustrate what is lost when the report and label disagree. The OAuthLib captures contain no reports for the affected comparisons, so they offer no evidence about why either engine missed them.

## 10. Latency and API cost

I measured elapsed time separately for Bandit and the LLM reviewer on each case. To estimate sequential Hybrid latency, I added those measurements and the measured time spent matching the reports. This **reconstructed** value does not measure a live Hybrid endpoint request. Matching took at most 3.9 ms.

**Table 5.** Median per-case latency in seconds, rounded to three decimals.

| Stratum | Bandit, measured | LLM, measured | Hybrid, reconstructed |
|---|---:|---:|---:|
| OWASP | 0.149 | 1.812 | 1.947 |
| OAuthLib | 0.153 | 1.608 | 1.762 |

![Figure 4. Measured and reconstructed per-case latency](figures/04-latency.svg)

**Figure 4.** Three timing values per case. The open diamond marks a reconstruction from component timings.

The API reported 10,131 input tokens, 1,768 output tokens, and zero cached input tokens. Applying the model's standard rates of $0.75 per million uncached input tokens and $4.50 per million output tokens yields $0.01555425. The calculated cost matched the increase in the local ledger. The estimated reservation was $0.09317550 against a $0.25 planning ceiling. Bandit and local matching incurred no API charge. [7]

![Figure 5. Usage cost, reservation estimate, and planning ceiling](figures/05-cost.svg)

**Figure 5.** The usage-based cost, conservative reservation estimate, and approved planning ceiling represent different quantities. The estimate and ceiling are not charges.

## 11. Threats to validity and research limitations

**External validity.** The pilot contains 12 selected inputs across five CWE families. Several OWASP cases share templates, so the observations are correlated. Public benchmark code or similar examples may have appeared in model training. The balanced sample is useful for comparing the selected cases, but it does not reflect how often vulnerabilities occur in production. Two OAuthLib comparisons in one affected file provide limited real-world coverage.

**Construct validity.** A report can describe a relevant weakness and still miss the frozen label because of the CWE or line requirement. The related-CWE table handles only a few relationships. A scoped negative rules out only the weakness under review. The ten out-of-scope LLM reports are part of the raw output, so scoped precision and false-positive rates cannot describe the whole review burden. Some OWASP labels depend on benchmark context that the source does not establish, and the OAuthLib excerpts leave out the surrounding grant logic.

**Internal and conclusion validity.** I used one model pass per input. Reusing those outputs controls model-response variation between standalone LLM and Hybrid in this run, but the pilot cannot measure variability across runs or model versions. I reviewed the labels with access to upstream evidence and did not measure agreement between reviewers. With zero shared Hybrid matches, this run does not evaluate how well the matcher deduplicates findings. The differences are descriptive and do not establish statistical significance or production readiness.

## 12. Future research directions

I would extend the real-world group with vulnerable/fixed pairs from different projects, using comparable excerpts and clear source anchors. Repeated runs under a preregistered protocol could quantify how much the results change across model responses. A second reviewer could help resolve disagreements about which line and CWE best describe a finding. I would also evaluate the matcher on cases where both engines detect the same weakness, including cases with ambiguous same-line reports. The excluded Flask cache-header advisory is a candidate for a separate study that supplies deployment context to every mode and defines how to score an omitted statement.

## 13. Conclusion

On the ten OWASP cases, combining the original reports raised recall to 0.600 and F1 to 0.600. The gain is traceable to three findings: Bandit's weak-randomness detection and the model's cookie and redirect detections. The matcher did not produce a shared entry. Both engines missed the affected OAuthLib comparisons, and Hybrid therefore missed them as well. The pilot shows that complementary detections can help on this benchmark sample. It does not establish a broader advantage on real-world Python vulnerabilities.

## 14. Author contributions and AI-assisted development

I implemented the `AnalysisModePicker` component and the `matches_exact` scoring predicate, preserved at `bf1bff5` and `597f570`. My development exercises also included the Bandit finding parser, LLM finding validator, Hybrid pair classifier, and API source-request validator. I reviewed the dataset labels and spans, directed the change to reuse the same analyzer captures, and ran the approved pilot from my terminal. The development status, Git history, and labeling notes document these contributions. [9]

I used ChatGPT and Codex for implementation guidance and assistance with scaffolding, code, tests, source verification, offline analysis, and report production. Their role in developing Sentra and preparing the report was separate from the reviewer model evaluated in the pilot.

## 15. References

[1] PyCQA. *Bandit documentation*. Project documentation for the AST-based Python security scanner. Bandit 1.9.4 was used in the pilot. Accessed November 28, 2026. [https://bandit.readthedocs.io/en/latest/](https://bandit.readthedocs.io/en/latest/)

[2] OpenAI. *Structured model outputs*. API documentation. Accessed November 28, 2026. [https://developers.openai.com/api/docs/guides/structured-outputs](https://developers.openai.com/api/docs/guides/structured-outputs)

[3] MITRE. *CWE-208: Observable Timing Discrepancy*. Common Weakness Enumeration. Accessed November 28, 2026. [https://cwe.mitre.org/data/definitions/208.html](https://cwe.mitre.org/data/definitions/208.html)

[4] OWASP Benchmark Project. *BenchmarkPython*. Source repository and expected-results CSV, revision `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`. Accessed November 28, 2026. [https://github.com/OWASP-Benchmark/BenchmarkPython/tree/f1291485808b66e20ddb6b01b10dc71b3df8c8ba](https://github.com/OWASP-Benchmark/BenchmarkPython/tree/f1291485808b66e20ddb6b01b10dc71b3df8c8ba)

[5] CVE Program. 2026. *CVE-2026-49265*. Published CVE record, GitHub CNA. Accessed November 28, 2026. [https://www.cve.org/CVERecord?id=CVE-2026-49265](https://www.cve.org/CVERecord?id=CVE-2026-49265)

[6] OAuthLib Community. *OAuthLib*, releases 3.3.1 and 4.0.0. Source revisions `a2779c65b3e961f1b49c05a2417c0ae819f3f8c4` and `145a9a4690cb4d9de30d15fcc2984e34c49df741`. Accessed November 28, 2026. [https://github.com/oauthlib/oauthlib/tree/a2779c65b3e961f1b49c05a2417c0ae819f3f8c4](https://github.com/oauthlib/oauthlib/tree/a2779c65b3e961f1b49c05a2417c0ae819f3f8c4) and [https://github.com/oauthlib/oauthlib/tree/145a9a4690cb4d9de30d15fcc2984e34c49df741](https://github.com/oauthlib/oauthlib/tree/145a9a4690cb4d9de30d15fcc2984e34c49df741)

[7] OpenAI. *GPT-5.4 mini*. Model documentation and standard token prices, snapshot `gpt-5.4-mini-2026-03-17`. Accessed November 28, 2026. [https://developers.openai.com/api/docs/models/gpt-5.4-mini](https://developers.openai.com/api/docs/models/gpt-5.4-mini)

[8] Sentra. 2026. *Frozen experiment checkpoint*. Private project repository, revision `148fd8f39041d588cac59ca01243dfaf6688004b`. Includes the [pilot lock](../evaluation/pilot_lock.json), [manifest](../datasets/held_out/pilot_manifest.json), and [scoring protocol](../evaluation/protocol.md). [https://github.com/ferchitp/Sentra/commit/148fd8f39041d588cac59ca01243dfaf6688004b](https://github.com/ferchitp/Sentra/commit/148fd8f39041d588cac59ca01243dfaf6688004b)

[9] Sentra. 2026. *Development and labeling records*. Private project repository. See [development status](../../DEVELOPMENT_STATUS.md), [practice label review](../datasets/development/labeling_review.md), and [held-out label review](../datasets/held_out/labeling_review.md). Implementation checkpoints `bf1bff5` and `597f570`. [https://github.com/ferchitp/Sentra](https://github.com/ferchitp/Sentra)

[10] Lipp, Stephan, Sebastian Banescu, and Alexander Pretschner. 2022. “An Empirical Study on the Effectiveness of Static C Code Analyzers for Vulnerability Detection.” *Proceedings of the 31st ACM SIGSOFT International Symposium on Software Testing and Analysis*, pp. 544–555. [https://doi.org/10.1145/3533767.3534380](https://doi.org/10.1145/3533767.3534380)

[11] Ullah, Saad, Mingji Han, Saurabh Pujar, Hammond Pearce, Ayse Coskun, and Gianluca Stringhini. 2024. “LLMs Cannot Reliably Identify and Reason About Security Vulnerabilities (Yet?): A Comprehensive Evaluation, Framework, and Benchmarks.” *IEEE Symposium on Security and Privacy*, pp. 862–880. [https://doi.org/10.1109/SP54263.2024.00210](https://doi.org/10.1109/SP54263.2024.00210)

[12] Li, Ziyang, Saikat Dutta, and Mayur Naik. 2025. “IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities.” *International Conference on Learning Representations*. [https://proceedings.iclr.cc/paper_files/paper/2025/hash/582d4e27fa24168f3af1f4582655034b-Abstract-Conference.html](https://proceedings.iclr.cc/paper_files/paper/2025/hash/582d4e27fa24168f3af1f4582655034b-Abstract-Conference.html)
