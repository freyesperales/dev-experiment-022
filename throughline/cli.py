"""Command-line interface.

    python -m throughline CAPTURE.json [--json] [--fail-on SEVERITY]

Exit code is the CI gate: nonzero when a finding meets the ``--fail-on``
threshold (default HIGH), so this drops straight into a pipeline step.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .audit import audit_text
from .model import Severity
from .parse import CaptureError
from .report import render_json, render_text
from .score import gate_exit_code

_SEVERITY_CHOICES = {s.label.lower(): s for s in Severity}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="throughline",
        description=(
            "Offline, LLM-free cross-channel taint-flow auditor for a captured "
            "MCP session. Flags untrusted values that reach a dangerous sink in "
            "another channel."
        ),
    )
    p.add_argument("capture", help="path to a capture JSON file")
    p.add_argument(
        "--json", action="store_true", help="emit machine-readable JSON instead of text"
    )
    p.add_argument(
        "--fail-on",
        default="high",
        choices=sorted(_SEVERITY_CHOICES),
        help="minimum severity that fails the CI gate (default: high)",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    path = Path(args.capture)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"throughline: cannot read {path}: {exc}", file=sys.stderr)
        return 2

    try:
        result = audit_text(text)
    except CaptureError as exc:
        print(f"throughline: invalid capture: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(render_json(result))
    else:
        print(render_text(result))

    return gate_exit_code(result.findings, _SEVERITY_CHOICES[args.fail_on])


if __name__ == "__main__":
    raise SystemExit(main())
