"""Validate and export the captured pilot offline. This module never invokes analyzers."""

import argparse
from collections import Counter
from dataclasses import asdict
import hashlib
import json
from math import isclose, isfinite
from pathlib import Path
from statistics import median

from backend.app.analyzers.llm_budget import usage_cost_nanodollars
from backend.app.analyzers.models import Finding
from research.evaluation.run_pilot import MODES, PilotInput, summarize
from research.evaluation.score import EvaluationCase, GroundTruthFinding, SharedPrediction, score_cases


ROOT = Path(__file__).resolve().parents[2]
REPORT = Path(__file__).resolve().parent
JOURNAL_SHA256 = "361cec69097966aa3e3ec7c5670aad7dd3b96a5617fdd2f5821a7c6ea21f1fd2"
CHECKPOINT = "148fd8f39041d588cac59ca01243dfaf6688004b"


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def require(condition):
    if not condition:
        raise ValueError("Captured pilot or frozen artifacts failed validation.")


def hybrid_prediction(entry):
    bandit = Finding(**entry["bandit"]) if entry["bandit"] else None
    llm = Finding(**entry["llm"]["finding"]) if entry["llm"] else None
    if bandit and llm:
        return SharedPrediction(bandit, llm)
    return bandit or llm


def export(journal: Path) -> dict:
    raw = journal.read_bytes()
    require(checksum(raw) == JOURNAL_SHA256)
    events = [json.loads(line) for line in raw.splitlines()]
    lock = json.loads((ROOT / "research/evaluation/pilot_lock.json").read_bytes())
    for path, expected in lock["sha256"].items():
        require(checksum((ROOT / path).read_bytes()) == expected)
    manifest = json.loads((ROOT / "research/datasets/held_out/pilot_manifest.json").read_bytes())
    cases = sorted(manifest["cases"], key=lambda case: case["case_id"])
    require(manifest["frozen"] and len(cases) == lock["case_count"] and len(events) == 4 * len(cases) + 2)
    start, end = events[0], events[-1]
    require(start["event"] == "run_started" and end["event"] == "run_completed")
    require(start["lock"] == lock and start["preflight"]["checkout_commit"] == CHECKPOINT)
    require(start["preflight"]["runtime"] == lock["runtime"])
    require(start["case_hashes"] == {case["case_id"]: case["sha256"] for case in cases})

    captures = []
    sanitized_cases = []
    timings = {}
    usage_totals = Counter()
    costs = Counter()
    raw_counts = Counter()
    outcome_counts = {mode: Counter() for mode in MODES}
    for index, case in enumerate(cases):
        case_id = case["case_id"]
        batch = events[1 + index * 4 : 5 + index * 4]
        require([event["event"] for event in batch] == [
            "bandit_result", "llm_attempt_started", "llm_result", "hybrid_result"
        ])
        require(all(event["case_id"] == case_id for event in batch))
        bandit, llm, hybrid = (batch[i]["result"] for i in (0, 2, 3))
        require(bandit["outcome"] == llm["outcome"] == "success" and hybrid["outcome"] == "complete")
        require(llm["requested_model"] == llm["returned_model"] == lock["runtime"]["model"])
        require(llm["prompt_version"] == lock["runtime"]["prompt"])
        matching = hybrid["matching"]
        require(matching["matching_rule_version"] == lock["runtime"]["matcher"])
        require(matching["cwe_relationship_version"] == lock["runtime"]["cwe_relationships"])
        cost = usage_cost_nanodollars(**llm["usage"])
        require(cost == llm["reported_cost_nanodollars"])
        usage_totals.update(llm["usage"])
        costs.update(reported=cost, reservation=llm["estimated_cost_nanodollars"])
        latency = {
            "bandit": bandit["latency_seconds"], "llm": llm["latency_seconds"],
            "hybrid_reconstructed": hybrid["reconstructed_latency_seconds"],
        }
        overhead = hybrid["matching_overhead_seconds"]
        require(all(isfinite(value) and value >= 0 for value in (*latency.values(), overhead)))
        require(isclose(latency["hybrid_reconstructed"], latency["bandit"] + latency["llm"] + overhead, abs_tol=1e-12))
        timings[case_id] = latency
        labels = tuple(
            GroundTruthFinding(f'CWE-{finding["cwe"]}', tuple(map(tuple, finding["spans"])))
            for finding in case["findings"]
        )
        predictions = {
            "bandit": tuple(Finding(**finding) for finding in bandit["findings"]),
            "llm": tuple(Finding(**finding["finding"]) for finding in llm["findings"]),
            "hybrid": tuple(hybrid_prediction(entry) for entry in matching["entries"]),
        }
        require(all(predictions["hybrid"]))
        outcomes = dict.fromkeys(MODES, "complete")
        for mode in MODES:
            outcome_counts[mode][outcomes[mode]] += 1
            raw_counts[mode] += len(predictions[mode])
        modes = {
            mode: EvaluationCase(case_id, outcomes[mode], labels, predictions[mode]) for mode in MODES
        }
        authority = case["label_authority"]
        captures.append((PilotInput(case_id, authority, "", labels, f'CWE-{case["cwe_under_test"]}',
                                   case["sha256"], llm["estimated_cost_nanodollars"]), modes))
        matches = [
            {
                "cwe": label.cwe_id, "spans": [list(span) for span in label.line_spans],
                **{
                    scoring: {
                        mode: bool(score_cases(
                            [EvaluationCase(case_id, "complete", (label,), predictions[mode])],
                            mode=scoring,
                        ).true_positives)
                        for mode in MODES
                    }
                    for scoring in lock["experiment"]["scoring_modes"]
                },
            }
            for label in labels
        ]
        sanitized_cases.append({
            "case_id": case_id, "label_authority": authority, "group_id": case["group_id"],
            "outcome_by_mode": outcomes, "raw_prediction_count": {mode: len(predictions[mode]) for mode in MODES},
            "hybrid_origin_counts": dict(Counter(entry["origin"] for entry in matching["entries"])),
            "latency_seconds": {**latency, "matching_overhead": overhead},
            "ground_truth_occurrences": matches,
        })

    metrics = summarize(captures, lock)
    require(timings == end["per_case_latency_seconds"] and metrics == end["metrics_by_authority"])
    require(costs["reservation"] == start["preflight"]["estimated_reservation_nanodollars"])
    for authority, stratum in metrics.items():
        selected = [case for case in sanitized_cases if case["label_authority"] == authority]
        for mode in MODES:
            for scoring in ("exact", "related"):
                marked = sum(occurrence[scoring][mode] for case in selected for occurrence in case["ground_truth_occurrences"])
                require(marked == stratum["modes"][mode]["scores"][scoring]["true_positives"])
    strata = {}
    for authority, stratum in metrics.items():
        selected = [case for case in sanitized_cases if case["label_authority"] == authority]
        strata[authority] = {
            "common_completed_cases": len(stratum["common_completed_case_ids"]),
            "modes": {
                mode: {
                    "scoring": values["scores"],
                    "out_of_scope_prediction_count": sum(map(len, values["excluded_predictions"].values())),
                }
                for mode, values in stratum["modes"].items()
            },
            "median_latency_seconds": {
                mode: median(case["latency_seconds"][mode] for case in selected)
                for mode in ("bandit", "llm", "hybrid_reconstructed")
            },
        }
    # Publish per-case score counts, with the same dataset-wide scope as the frozen runner.
    for case, capture in zip(sanitized_cases, captures, strict=True):
        _, modes = capture
        per_mode = metrics[case["label_authority"]]["modes"]
        case["scoring_by_mode"] = {}
        for mode, evaluation in modes.items():
            exclusions = per_mode[mode]["excluded_predictions"].get(case["case_id"], [])
            kept = list(evaluation.predictions)
            for excluded in exclusions:
                index = next(i for i, prediction in enumerate(kept) if asdict(prediction) == excluded)
                del kept[index]
            normalized = EvaluationCase(evaluation.case_id, evaluation.outcome, evaluation.labels, tuple(kept))
            case["scoring_by_mode"][mode] = {
                scoring: {
                    key: getattr(score, key) for key in ("true_positives", "false_positives", "false_negatives")
                }
                for scoring in ("exact", "related") for score in [score_cases([normalized], mode=scoring)]
            }
    require(journal.read_bytes() == raw)
    return {
        "schema_version": 1, "experiment_checkpoint": CHECKPOINT,
        "manifest_sha256": lock["sha256"]["research/datasets/held_out/pilot_manifest.json"],
        "scoring_protocol_sha256": lock["sha256"]["research/evaluation/protocol.md"],
        "runtime": lock["runtime"], "scoring_scope": lock["experiment"]["scope"],
        "scan_counts": {"bandit": len(cases), "llm_requests": len(cases), "hybrid_additional_requests": 0},
        "outcome_counts": {mode: {state: counts[state] for state in ("complete", "partial", "failed")}
                           for mode, counts in outcome_counts.items()},
        "api_usage": dict(usage_totals),
        "api_cost_nanodollars": {**costs, "planning_ceiling": lock["planning_ceiling_nanodollars"]},
        "raw_prediction_counts": dict(raw_counts), "strata": strata, "cases": sanitized_cases,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--journal", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=REPORT / "pilot_results.json")
    args = parser.parse_args()
    if args.output.resolve() == args.journal.resolve() or args.output.resolve().is_relative_to(ROOT / "backend/.runtime"):
        parser.error("Choose an export path outside the private runtime directory.")
    args.output.write_text(json.dumps(export(args.journal), indent=2, sort_keys=True, allow_nan=False) + "\n")


if __name__ == "__main__":
    main()
