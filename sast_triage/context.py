"""Gather the code *around* a finding, so a verdict isn't made from one line.

For Python we parse the file and pull out the whole enclosing function plus
the module's imports and constants. For other languages we fall back to a
window of lines around the finding.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding

WINDOW = 15            # lines either side, for non-Python files
MAX_FUNC_LINES = 150   # cap on how much of a giant function we include
MAX_HEADER_LINES = 40

TEST_MARKERS = ("/tests/", "/test/", "/testing/", "/fixtures/", "conftest.py")


@dataclass
class CodeContext:
    finding: Finding
    path: Path | None
    language: str
    lines: list[str] = field(default_factory=list)
    tree: ast.Module | None = None
    func: ast.AST | None = None            # innermost def containing the line
    func_name: str | None = None
    func_start: int = 0
    func_end: int = 0

    # ---- helpers -------------------------------------------------------
    @property
    def found(self) -> bool:
        return bool(self.lines)

    @property
    def is_test_file(self) -> bool:
        p = "/" + self.finding.uri.replace("\\", "/").lower()
        name = p.rsplit("/", 1)[-1]
        return (
            any(m in p for m in TEST_MARKERS)
            or name.startswith("test_")
            or name.endswith("_test.py")
        )

    def line(self, n: int) -> str:
        return self.lines[n - 1] if 1 <= n <= len(self.lines) else ""

    def flagged_text(self) -> str:
        f = self.finding
        return "\n".join(self.line(n) for n in range(f.start_line, f.end_line + 1))

    def numbered(self, start: int, end: int) -> str:
        f = self.finding
        out = []
        for n in range(max(1, start), min(len(self.lines), end) + 1):
            mark = ">>" if f.start_line <= n <= f.end_line else "  "
            out.append(f"{mark} {n:>5} | {self.lines[n - 1]}")
        return "\n".join(out)

    def enclosing_excerpt(self) -> str:
        """Numbered source of the enclosing function, or a window of lines."""
        f = self.finding
        if self.func is not None:
            start, end = self.func_start, self.func_end
            if end - start > MAX_FUNC_LINES:
                half = MAX_FUNC_LINES // 2
                start = max(start, f.start_line - half)
                end = min(end, f.end_line + half)
            return self.numbered(start, end)
        return self.numbered(f.start_line - WINDOW, f.end_line + WINDOW)

    def module_header(self) -> str:
        """Imports and top-level constant assignments (Python only)."""
        if self.tree is None:
            return ""
        picked: list[int] = []
        for node in self.tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign)):
                picked.extend(range(node.lineno, (node.end_lineno or node.lineno) + 1))
        picked = picked[:MAX_HEADER_LINES]
        return "\n".join(f"   {n:>5} | {self.line(n)}" for n in picked)


def build_context(finding: Finding, path: Path | None) -> CodeContext:
    lang = _language_for(finding.uri)
    ctx = CodeContext(finding=finding, path=path, language=lang)
    if path is None:
        return ctx
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ctx
    ctx.lines = text.splitlines()

    if lang == "python":
        try:
            ctx.tree = ast.parse(text)
        except SyntaxError:
            ctx.tree = None
        if ctx.tree is not None:
            func = innermost_def(ctx.tree, finding.start_line)
            if func is not None:
                ctx.func = func
                ctx.func_name = func.name
                deco = [d.lineno for d in getattr(func, "decorator_list", [])]
                ctx.func_start = min([func.lineno] + deco)
                ctx.func_end = func.end_lineno or func.lineno
    return ctx


def innermost_def(tree: ast.AST, line: int):
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.lineno <= line <= (node.end_lineno or node.lineno):
                if best is None or node.lineno >= best.lineno:
                    best = node
    return best


def _language_for(uri: str) -> str:
    ext = uri.rsplit(".", 1)[-1].lower() if "." in uri else ""
    return {
        "py": "python", "js": "javascript", "jsx": "javascript", "ts": "typescript",
        "tsx": "typescript", "java": "java", "go": "go", "rb": "ruby", "php": "php",
        "cs": "csharp", "c": "c", "cpp": "cpp", "rs": "rust", "kt": "kotlin",
    }.get(ext, ext or "text")
