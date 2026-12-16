"""Read SARIF reports (the standard JSON format most scanners can export)."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote, urlparse

from .models import Finding


def load_findings(sarif_path: str | Path) -> tuple[dict, list[Finding]]:
    """Return the raw SARIF document and a flat list of findings."""
    with open(sarif_path, encoding="utf-8-sig") as fh:
        doc = json.load(fh)

    findings: list[Finding] = []
    for run_idx, run in enumerate(doc.get("runs", [])):
        driver = run.get("tool", {}).get("driver", {})
        tool_name = driver.get("name", "unknown")
        rules = driver.get("rules", []) or []
        rules_by_id = {r.get("id"): r for r in rules if r.get("id")}

        for res_idx, res in enumerate(run.get("results", []) or []):
            rule_id = res.get("ruleId") or ""
            rule = None
            if "ruleIndex" in res and 0 <= res["ruleIndex"] < len(rules):
                rule = rules[res["ruleIndex"]]
            rule = rule or rules_by_id.get(rule_id) or {}
            rule_id = rule_id or rule.get("id", "")

            level = (
                res.get("level")
                or rule.get("defaultConfiguration", {}).get("level")
                or "warning"
            )

            locs = res.get("locations") or [{}]
            phys = locs[0].get("physicalLocation", {})
            uri = _uri_to_path(phys.get("artifactLocation", {}).get("uri", ""))
            region = phys.get("region", {})
            start = int(region.get("startLine", 1) or 1)
            end = int(region.get("endLine", start) or start)
            snippet = (region.get("snippet") or {}).get("text", "")

            findings.append(
                Finding(
                    index=len(findings),
                    run_index=run_idx,
                    result_index=res_idx,
                    tool=tool_name,
                    rule_id=rule_id,
                    rule_name=rule.get("name", "") or rule_id,
                    message=(res.get("message") or {}).get("text", ""),
                    level=level,
                    uri=uri,
                    start_line=start,
                    end_line=max(end, start),
                    snippet=snippet,
                    properties=res.get("properties", {}) or {},
                )
            )
    return doc, findings


def _uri_to_path(uri: str) -> str:
    if uri.startswith("file:"):
        parsed = urlparse(uri)
        path = unquote(parsed.path)
        # file:///C:/x -> /C:/x on Windows; drop the leading slash
        if len(path) > 2 and path[0] == "/" and path[2] == ":":
            path = path[1:]
        return path
    return unquote(uri)


def resolve_source(uri: str, roots: list[Path]) -> Path | None:
    """Find the file a finding points at, trying each root directory."""
    p = Path(uri)
    if p.is_absolute():
        return p if p.is_file() else None
    for root in roots:
        candidate = (root / p)
        if candidate.is_file():
            return candidate
    return None


def write_triaged_sarif(doc: dict, results, out_path: str | Path) -> None:
    """Write a copy of the SARIF with our verdicts attached.

    False positives get a SARIF `suppressions` entry, so GitHub code scanning
    and other SARIF viewers hide them automatically.
    """
    doc = json.loads(json.dumps(doc))  # deep copy
    for r in results:
        f = r.finding
        res = doc["runs"][f.run_index]["results"][f.result_index]
        props = res.setdefault("properties", {})
        props["triage/verdict"] = r.verdict.value
        props["triage/confidence"] = r.confidence.value
        props["triage/explanation"] = r.explanation
        props["triage/engine"] = r.engine
        if r.suggested_fix:
            props["triage/suggestedFix"] = r.suggested_fix
        if r.verdict.value == "false_positive":
            res["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": f"sast-triage ({r.engine}): {r.explanation}",
                }
            ]
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
