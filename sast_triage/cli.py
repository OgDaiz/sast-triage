"""Command-line entry point.

    sast-triage scan  <folder>        run Bandit, then triage its findings
    sast-triage triage <report.sarif> triage an existing SARIF report
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__, heuristics, report
from .context import build_context
from .models import Confidence, TriageResult, Verdict
from .sarif import load_findings, resolve_source, write_triaged_sarif

CONF_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2

    if args.command == "scan":
        target = Path(args.target).resolve()
        if not target.exists():
            print(f"error: {target} does not exist", file=sys.stderr)
            return 2
        sarif_path = Path(args.keep_sarif) if args.keep_sarif else \
            Path(tempfile.mkdtemp(prefix="sast-triage-")) / "bandit.sarif"
        if not _run_bandit(target, sarif_path):
            return 2
        roots = [target.parent, Path.cwd()]
    else:
        sarif_path = Path(args.report)
        if not sarif_path.is_file():
            print(f"error: {sarif_path} not found", file=sys.stderr)
            return 2
        roots = [Path(p) for p in args.src] + [Path.cwd(), sarif_path.resolve().parent]

    doc, findings = load_findings(sarif_path)
    if args.limit:
        findings = findings[: args.limit]
    if not findings:
        print("The report has no findings. Nothing to triage.")
        return 0

    engine = args.engine
    if engine == "auto":
        from .llm import credentials_available
        engine = "llm" if credentials_available() else "heuristic"
        if engine == "heuristic":
            print("No Anthropic credentials found; using the offline heuristic engine.\n"
                  "Set ANTHROPIC_API_KEY to use Claude (--engine llm).", file=sys.stderr)

    contexts = [build_context(f, resolve_source(f.uri, roots)) for f in findings]
    print(f"Triaging {len(contexts)} finding(s) with the {engine} engine...", file=sys.stderr)

    if engine == "llm":
        results = _run_llm(contexts, args)
        if results is None:
            return 2
    else:
        results = [heuristics.triage(c) for c in contexts]

    # Low-confidence "false positive" calls are downgraded so nothing real is hidden.
    min_rank = CONF_RANK[Confidence(args.min_fp_confidence)]
    for r in results:
        if r.verdict == Verdict.FALSE_POSITIVE and CONF_RANK[r.confidence] < min_rank:
            r.explanation = f"(Downgraded from false positive: confidence too low.) {r.explanation}"
            r.verdict = Verdict.NEEDS_REVIEW

    report.print_summary(results)

    for out_file in (args.md, args.json, args.sarif_out):
        if out_file:
            Path(out_file).parent.mkdir(parents=True, exist_ok=True)

    if args.md:
        Path(args.md).write_text(report.to_markdown(results, str(sarif_path)), encoding="utf-8")
        print(f"\nMarkdown report: {args.md}")
    if args.json:
        Path(args.json).write_text(report.to_json(results), encoding="utf-8")
        print(f"JSON results:    {args.json}")
    if args.sarif_out:
        write_triaged_sarif(doc, results, args.sarif_out)
        print(f"Triaged SARIF:   {args.sarif_out}")

    if args.fail_on == "none":
        return 0
    bad = {Verdict.TRUE_POSITIVE} if args.fail_on == "true_positive" \
        else {Verdict.TRUE_POSITIVE, Verdict.NEEDS_REVIEW}
    return 1 if any(r.verdict in bad for r in results) else 0


def _run_llm(contexts, args) -> list[TriageResult] | None:
    import anthropic
    from .llm import LLMTriager

    try:
        triager = LLMTriager(model=args.model, effort=args.effort)
    except Exception as e:  # missing credentials surface here
        print(f"error: could not create the Anthropic client: {e}", file=sys.stderr)
        return None

    done = 0

    def work(ctx):
        nonlocal done
        r = triager.triage(ctx)
        done += 1
        print(f"  [{done}/{len(contexts)}] {ctx.finding.rule_id} {ctx.finding.location}",
              file=sys.stderr)
        return r

    try:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            return list(pool.map(work, contexts))
    except anthropic.AuthenticationError as e:
        print(f"error: Anthropic rejected the credentials: {e.message}", file=sys.stderr)
        return None


def _run_bandit(target: Path, out: Path) -> bool:
    exe = shutil.which("bandit")
    cmd = [exe] if exe else [sys.executable, "-m", "bandit"]
    out = out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    # Run from the parent folder so the report holds short relative paths.
    cmd += ["-q", "-r", target.name, "-f", "sarif", "-o", str(out)]
    print(f"Running Bandit on {target} ...", file=sys.stderr)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=target.parent)
    except FileNotFoundError:
        print("error: Bandit is not installed. Run: pip install \"bandit[sarif]\"", file=sys.stderr)
        return False
    # Bandit exits 1 when it finds issues; only a missing report is a failure.
    if not out.is_file():
        print("error: Bandit did not produce a report.\n" + proc.stderr, file=sys.stderr)
        return False
    return True


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sast-triage",
        description="Sort scanner warnings into real problems, false alarms and "
                    "needs-review, with a plain-English reason for each.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--engine", choices=["auto", "heuristic", "llm"], default="auto",
                        help="heuristic = offline rules; llm = Claude; auto = llm if "
                             "credentials exist (default)")
    common.add_argument("--model", default="claude-opus-5-5", help="Claude model for --engine llm")
    common.add_argument("--effort", default="medium", choices=["low", "medium", "high", "xhigh", "max"],
                        help="how hard Claude thinks per finding (default: medium)")
    common.add_argument("--workers", type=int, default=4, help="parallel API calls (default: 4)")
    common.add_argument("--limit", type=int, default=0, help="only triage the first N findings")
    common.add_argument("--min-fp-confidence", default="medium", choices=["low", "medium", "high"],
                        help="false-positive calls below this confidence become needs-review")
    common.add_argument("--md", metavar="FILE", help="write a Markdown report")
    common.add_argument("--json", metavar="FILE", help="write JSON results")
    common.add_argument("--sarif-out", metavar="FILE",
                        help="write the SARIF back with verdicts; false positives are suppressed")
    common.add_argument("--fail-on", default="none",
                        choices=["none", "true_positive", "needs_review"],
                        help="exit with code 1 if any finding has this verdict (for CI)")

    t = sub.add_parser("triage", parents=[common], help="triage an existing SARIF report")
    t.add_argument("report", help="path to a .sarif file (Bandit, Semgrep, CodeQL, ...)")
    t.add_argument("--src", action="append", default=[],
                   help="folder the report's file paths are relative to (repeatable)")

    s = sub.add_parser("scan", parents=[common], help="run Bandit on a folder, then triage")
    s.add_argument("target", help="folder or file to scan")
    s.add_argument("--keep-sarif", metavar="FILE", help="also save Bandit's raw SARIF here")
    return p


if __name__ == "__main__":
    sys.exit(main())
