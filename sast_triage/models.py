"""Plain data types shared by every part of the tool."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    NEEDS_REVIEW = "needs_review"

    @property
    def label(self) -> str:
        return {
            "true_positive": "TRUE POSITIVE",
            "false_positive": "FALSE POSITIVE",
            "needs_review": "NEEDS REVIEW",
        }[self.value]


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass
class Finding:
    """One warning taken from a SARIF report."""

    index: int                 # position in our flat list (stable id)
    run_index: int             # which SARIF run it came from
    result_index: int          # which result inside that run
    tool: str                  # e.g. "Bandit", "Semgrep"
    rule_id: str               # e.g. "B608"
    rule_name: str             # e.g. "hardcoded_sql_expressions"
    message: str
    level: str                 # error | warning | note
    uri: str                   # file path as written in the report
    start_line: int
    end_line: int
    snippet: str = ""
    properties: dict[str, Any] = field(default_factory=dict)

    @property
    def location(self) -> str:
        return f"{self.uri}:{self.start_line}"


@dataclass
class TriageResult:
    finding: Finding
    verdict: Verdict
    confidence: Confidence
    explanation: str
    engine: str                          # "heuristic" or "llm:<model>"
    evidence_lines: list[int] = field(default_factory=list)
    suggested_fix: str = ""
    context_excerpt: str = ""            # the code we looked at, for the report

    def to_dict(self) -> dict[str, Any]:
        f = self.finding
        return {
            "index": f.index,
            "tool": f.tool,
            "rule_id": f.rule_id,
            "rule_name": f.rule_name,
            "message": f.message,
            "level": f.level,
            "file": f.uri,
            "line": f.start_line,
            "verdict": self.verdict.value,
            "confidence": self.confidence.value,
            "explanation": self.explanation,
            "evidence_lines": self.evidence_lines,
            "suggested_fix": self.suggested_fix,
            "engine": self.engine,
        }
