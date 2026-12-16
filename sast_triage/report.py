"""Turn triage results into a terminal summary, Markdown and JSON."""
from __future__ import annotations

import json
import os
import sys
from collections import Counter

from .models import TriageResult, Verdict

ORDER = {Verdict.TRUE_POSITIVE: 0, Verdict.NEEDS_REVIEW: 1, Verdict.FALSE_POSITIVE: 2}
ICON = {Verdict.TRUE_POSITIVE: "[!]", Verdict.NEEDS_REVIEW: "[?]", Verdict.FALSE_POSITIVE: "[ok]"}
COLOR = {Verdict.TRUE_POSITIVE: "\033[31m", Verdict.NEEDS_REVIEW: "\033[33m",
         Verdict.FALSE_POSITIVE: "\033[32m"}
RESET = "\033[0m"


def _use_color() -> bool:
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        os.system("")  # turns on ANSI colours in the Windows console
    return True


def counts(results: list[TriageResult]) -> Counter:
    return Counter(r.verdict for r in results)


def print_summary(results: list[TriageResult]) -> None:
    color = _use_color()
    c = counts(results)
    total = len(results)
    print()
    for r in sorted(results, key=lambda r: (ORDER[r.verdict], r.finding.uri, r.finding.start_line)):
        f = r.finding
        tag = f"{ICON[r.verdict]} {r.verdict.label:<14}"
        if color:
            tag = COLOR[r.verdict] + tag + RESET
        print(f"{tag} {f.rule_id:<6} {f.location:<38} ({r.confidence.value})")
        print(f"      {r.explanation}")
    print()
    print(f"Scanner raised {total} warning(s):")
    print(f"  {c[Verdict.TRUE_POSITIVE]:>3} real problem(s) to fix")
    print(f"  {c[Verdict.NEEDS_REVIEW]:>3} need a human look")
    print(f"  {c[Verdict.FALSE_POSITIVE]:>3} false alarm(s) filtered out")
    if total:
        print(f"Noise removed: {100 * c[Verdict.FALSE_POSITIVE] / total:.0f}%")


def to_markdown(results: list[TriageResult], source: str) -> str:
    c = counts(results)
    total = len(results)
    noise = f"{100 * c[Verdict.FALSE_POSITIVE] / total:.0f}%" if total else "n/a"
    out = [
        "# SAST triage report",
        "",
        f"Source report: `{source}`",
        "",
        "| | Count |",
        "|---|---|",
        f"| Warnings from scanner | {total} |",
        f"| Real problems (true positive) | {c[Verdict.TRUE_POSITIVE]} |",
        f"| Needs a human look | {c[Verdict.NEEDS_REVIEW]} |",
        f"| False alarms filtered out | {c[Verdict.FALSE_POSITIVE]} |",
        f"| **Noise removed** | **{noise}** |",
        "",
        "## Overview",
        "",
        "| Verdict | Rule | Location | Confidence |",
        "|---|---|---|---|",
    ]
    ordered = sorted(results, key=lambda r: (ORDER[r.verdict], r.finding.uri, r.finding.start_line))
    for r in ordered:
        f = r.finding
        out.append(f"| {r.verdict.label} | {f.rule_id} | `{f.location}` | {r.confidence.value} |")

    for verdict, title in ((Verdict.TRUE_POSITIVE, "Real problems"),
                           (Verdict.NEEDS_REVIEW, "Needs review"),
                           (Verdict.FALSE_POSITIVE, "False alarms")):
        group = [r for r in ordered if r.verdict == verdict]
        if not group:
            continue
        out += ["", f"## {title}"]
        for r in group:
            f = r.finding
            out += [
                "",
                f"### {f.rule_id} at `{f.location}`",
                "",
                f"**Scanner said:** {f.message}  ",
                f"**Verdict:** {r.verdict.label} ({r.confidence.value} confidence, {r.engine})",
                "",
                r.explanation,
            ]
            if r.suggested_fix:
                out += ["", f"**Fix:** {r.suggested_fix}"]
            if r.context_excerpt:
                out += ["", "<details><summary>Code</summary>", "", "```text",
                        r.context_excerpt, "```", "", "</details>"]
    return "\n".join(out) + "\n"


def to_json(results: list[TriageResult]) -> str:
    c = counts(results)
    return json.dumps({
        "summary": {
            "total": len(results),
            "true_positive": c[Verdict.TRUE_POSITIVE],
            "needs_review": c[Verdict.NEEDS_REVIEW],
            "false_positive": c[Verdict.FALSE_POSITIVE],
        },
        "findings": [r.to_dict() for r in results],
    }, indent=2)
