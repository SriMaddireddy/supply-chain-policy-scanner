"""Command-line interface for local policy scans."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .cyclonedx import adapt
from .input import load_manifest
from .policy import Policy, PolicyError
from .scanner import Finding, scan_document


SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chain-policy", description="Scan a software component manifest"
    )
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--input-format", choices=("native", "cyclonedx"), default="native")
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument(
        "--threshold", choices=("low", "medium", "high"), default="low"
    )
    return parser


def _render_text(findings: list[Finding]) -> str:
    if not findings:
        return "PASS: no policy violations"
    lines = [
        f"{finding.severity.upper():6} {finding.code} "
        f"{finding.component}: {finding.message}"
        for finding in findings
    ]
    lines.append(f"FAIL: {len(findings)} policy violation(s)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        policy = Policy.from_file(args.policy)
        document = load_manifest(args.manifest)
        if args.input_format == "cyclonedx":
            document = adapt(document)
    except (PolicyError, OSError, ValueError, UnicodeError, RecursionError) as error:
        print(f"INPUT ERROR: {error}", file=sys.stderr)
        return 2

    findings = scan_document(document, policy)
    if args.format == "json":
        print(json.dumps([finding.to_dict() for finding in findings], indent=2))
    else:
        print(_render_text(findings))

    threshold = SEVERITY_RANK[args.threshold]
    return int(
        any(SEVERITY_RANK.get(finding.severity, 3) >= threshold for finding in findings)
    )


if __name__ == "__main__":
    raise SystemExit(main())


