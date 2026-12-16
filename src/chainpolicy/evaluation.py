"""Reproducible evaluation against a labeled synthetic corpus."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .policy import Policy
from .scanner import _is_exact_version, scan_document


def _score(expected: set[tuple[int, str]], predicted: set[tuple[int, str]]) -> dict[str, float | int]:
    true_positive = len(expected & predicted)
    false_positive = len(predicted - expected)
    false_negative = len(expected - predicted)
    precision = true_positive / (true_positive + false_positive) if predicted else 0.0
    recall = true_positive / (true_positive + false_negative) if expected else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "true_positive": true_positive,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def evaluate(corpus: dict[str, object], policy: Policy) -> dict[str, object]:
    cases = corpus.get("cases")
    if not isinstance(cases, list):
        raise ValueError("corpus cases must be an array")

    expected: set[tuple[int, str]] = set()
    scanner_predictions: set[tuple[int, str]] = set()
    baseline_predictions: set[tuple[int, str]] = set()

    for index, case in enumerate(cases):
        if not isinstance(case, dict):
            raise ValueError(f"case {index} must be an object")
        expected_codes = case.get("expected_codes")
        manifest = case.get("manifest")
        if not isinstance(expected_codes, list) or not all(
            isinstance(code, str) for code in expected_codes
        ):
            raise ValueError(f"case {index} expected_codes must contain strings")
        expected.update((index, code) for code in expected_codes)
        scanner_predictions.update(
            (index, finding.code) for finding in scan_document(manifest, policy)
        )

        components = manifest.get("components", []) if isinstance(manifest, dict) else []
        if isinstance(components, list) and any(
            isinstance(component, dict)
            and not _is_exact_version(component.get("version"))
            for component in components
        ):
            baseline_predictions.add((index, "SC001"))

    return {
        "cases": len(cases),
        "labeled_case_rule_pairs": len(expected),
        "scanner": _score(expected, scanner_predictions),
        "version_only_baseline": _score(expected, baseline_predictions),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate scanner detections")
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    args = parser.parse_args(argv)
    corpus = json.loads(args.corpus.read_text(encoding="utf-8"))
    result = evaluate(corpus, Policy.from_file(args.policy))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
