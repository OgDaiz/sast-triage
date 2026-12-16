"""End-to-end checks: scan the demo app and compare every verdict to the answer key.

Run with:  python -m unittest discover -s tests -v
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sast_triage import heuristics  # noqa: E402
from sast_triage.context import build_context  # noqa: E402
from sast_triage.sarif import load_findings, resolve_source  # noqa: E402

DEMO = ROOT / "demo"

# (file, line, rule) -> expected verdict. This is the "answer key".
EXPECTED = {
    ("app.py", 10, "B403"): "false_positive",
    ("app.py", 13, "B404"): "false_positive",
    ("app.py", 21, "B105"): "true_positive",
    ("app.py", 24, "B105"): "false_positive",
    ("app.py", 36, "B608"): "true_positive",
    ("app.py", 44, "B608"): "false_positive",
    ("app.py", 53, "B602"): "true_positive",
    ("app.py", 58, "B602"): "false_positive",
    ("app.py", 58, "B607"): "needs_review",
    ("app.py", 66, "B311"): "true_positive",
    ("app.py", 73, "B311"): "false_positive",
    ("app.py", 80, "B324"): "false_positive",
    ("app.py", 85, "B324"): "true_positive",
    ("app.py", 93, "B301"): "true_positive",
    ("app.py", 100, "B501"): "true_positive",
    ("test_app.py", 4, "B105"): "false_positive",
    ("test_app.py", 8, "B101"): "false_positive",
    ("test_app.py", 12, "B101"): "false_positive",
}


def scan_demo(tmp: Path) -> Path:
    out = tmp / "bandit.sarif"
    subprocess.run([sys.executable, "-m", "bandit", "-q", "-r", "vulnerable_app",
                    "-f", "sarif", "-o", str(out)], cwd=DEMO, capture_output=True)
    return out


class HeuristicEngineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.sarif = scan_demo(cls.tmp)
        _, cls.findings = load_findings(cls.sarif)

    def test_every_finding_matches_answer_key(self):
        seen = set()
        for f in self.findings:
            key = (Path(f.uri).name, f.start_line, f.rule_id)
            ctx = build_context(f, resolve_source(f.uri, [DEMO]))
            result = heuristics.triage(ctx)
            with self.subTest(finding=key):
                self.assertIn(key, EXPECTED, "unexpected finding - update the answer key")
                self.assertEqual(result.verdict.value, EXPECTED[key], result.explanation)
            seen.add(key)
        self.assertEqual(seen, set(EXPECTED), "some expected findings were not reported")

    def test_cli_writes_outputs_and_fails_on_true_positive(self):
        md, js, sf = self.tmp / "r.md", self.tmp / "r.json", self.tmp / "r.sarif"
        proc = subprocess.run(
            [sys.executable, "-m", "sast_triage", "triage", str(self.sarif), "--src", str(DEMO),
             "--engine", "heuristic", "--md", str(md), "--json", str(js),
             "--sarif-out", str(sf), "--fail-on", "true_positive"],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        summary = json.loads(js.read_text())["summary"]
        self.assertEqual(summary, {"total": 18, "true_positive": 7,
                                   "needs_review": 1, "false_positive": 10})
        triaged = json.loads(sf.read_text())
        suppressed = [r for r in triaged["runs"][0]["results"] if r.get("suppressions")]
        self.assertEqual(len(suppressed), 10)
        self.assertIn("Noise removed", md.read_text())

    def test_missing_source_is_needs_review(self):
        f = self.findings[0]
        result = heuristics.triage(build_context(f, None))
        self.assertEqual(result.verdict.value, "needs_review")


class LLMEngineTest(unittest.TestCase):
    """Exercises the Claude code path with a fake client (no network, no key)."""

    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        _, findings = load_findings(scan_demo(tmp))
        self.finding = next(f for f in findings if f.rule_id == "B608" and f.start_line == 36)
        self.ctx = build_context(self.finding, resolve_source(self.finding.uri, [DEMO]))

    def _triager(self, response):
        from sast_triage import llm
        with mock.patch.object(llm.anthropic, "Anthropic") as client_cls:
            client_cls.return_value.beta.messages.create.return_value = response
            t = llm.LLMTriager()
        return t, client_cls.return_value.beta.messages.create

    def test_prompt_contains_function_and_marks_flagged_line(self):
        from sast_triage.llm import build_prompt
        prompt = build_prompt(self.ctx)
        self.assertIn("find_user_unsafe", prompt)
        self.assertIn(">>    36 |", prompt)
        self.assertIn("USERS_TABLE", prompt)  # module header included

    def test_parses_structured_answer(self):
        answer = {"verdict": "true_positive", "confidence": "high",
                  "explanation": "name flows into SQL.", "evidence_lines": [33, 36],
                  "suggested_fix": "Use a placeholder."}
        resp = SimpleNamespace(stop_reason="end_turn", model="claude-opus-5-5",
                               content=[SimpleNamespace(type="text", text=json.dumps(answer))])
        triager, create = self._triager(resp)
        result = triager.triage(self.ctx)
        self.assertEqual(result.verdict.value, "true_positive")
        self.assertEqual(result.evidence_lines, [33, 36])
        kwargs = create.call_args.kwargs
        self.assertEqual(kwargs["model"], "claude-opus-5-5")
        self.assertEqual(kwargs["output_config"]["format"]["type"], "json_schema")
        self.assertEqual(kwargs["fallbacks"], "default")

    def test_refusal_becomes_needs_review(self):
        resp = SimpleNamespace(stop_reason="refusal", model="claude-opus-5-5", content=[])
        triager, _ = self._triager(resp)
        self.assertEqual(triager.triage(self.ctx).verdict.value, "needs_review")


if __name__ == "__main__":
    unittest.main()
