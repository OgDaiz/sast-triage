"""Offline triage: hand-written rules that read the code around a finding.

No AI, no internet, no API key. It knows a dozen common Bandit rules well and
says "needs review" for everything else. The LLM engine (llm.py) handles the
long tail.
"""
from __future__ import annotations

import ast
import re
from typing import Callable

from .context import CodeContext
from .models import Confidence, TriageResult, Verdict

# Words that hint at what a value is *for*.
SECURITY_WORDS = re.compile(
    r"pass(word|wd)?|secret|token|nonce|salt|otp|auth|session|csrf|"
    r"api_?key|private|sign(ature)?|credential|reset|crypt|login",
    re.I,
)
BENIGN_WORDS = re.compile(
    r"cache|etag|checksum|fingerprint|dedup|digest_for_|filename|bucket|"
    r"shard|shuffle|sample|quiz|game|jitter|backoff|color|colour|demo|"
    r"mock|fake|seed|order|display|avatar",
    re.I,
)
PLACEHOLDER = re.compile(
    r"^$|^(changeme|change_me|xxx+|\*+|todo|tbd|none|null|password|secret|"
    r"example|dummy|placeholder|your[_-].*|<.*>|\$\{.*\}|%\(.*\)s|\{\{.*\}\})$",
    re.I,
)
TAINT_SOURCES = ("request", "input(", "sys.argv", "argv", ".form", ".args",
                 ".json", "cookies", "headers", "environ", "params", "query")


def triage(ctx: CodeContext) -> TriageResult:
    f = ctx.finding
    if not ctx.found:
        return _result(ctx, Verdict.NEEDS_REVIEW, Confidence.LOW,
                       f"Could not open the source file '{f.uri}', so the code "
                       "around this warning could not be checked. Pass --src.")
    rule = RULES.get(f.rule_id.upper())
    if rule is None:
        return _result(ctx, Verdict.NEEDS_REVIEW, Confidence.LOW,
                       f"No built-in check for rule {f.rule_id}. "
                       "Run with --engine llm for an AI-assisted verdict.")
    return rule(ctx)


# --------------------------------------------------------------------------
# Small AST helpers
# --------------------------------------------------------------------------

def _scope(ctx: CodeContext) -> ast.AST | None:
    return ctx.func if ctx.func is not None else ctx.tree


def _nodes_on_line(ctx: CodeContext, kinds) -> list[ast.AST]:
    """Nodes of the given kinds that overlap the flagged lines, smallest first."""
    if ctx.tree is None:
        return []
    f = ctx.finding
    hits = []
    for node in ast.walk(ctx.tree):
        if isinstance(node, kinds) and hasattr(node, "lineno"):
            end = getattr(node, "end_lineno", node.lineno) or node.lineno
            if node.lineno <= f.end_line and end >= f.start_line:
                hits.append(node)
    hits.sort(key=lambda n: ((n.end_lineno or n.lineno) - n.lineno, n.col_offset * -1))
    return hits


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _call_name(call: ast.Call) -> str:
    try:
        return ast.unparse(call.func)
    except Exception:  # pragma: no cover
        return ""


def _tainted(ctx: CodeContext) -> set[str]:
    """Variables that (probably) carry outside input: function parameters,
    plus anything assigned from them or from request/input/argv."""
    scope = _scope(ctx)
    if scope is None:
        return set()
    tainted: set[str] = set()
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        a = scope.args
        for arg in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg]:
            if arg is not None and arg.arg not in ("self", "cls"):
                tainted.add(arg.arg)

    assigns = [n for n in ast.walk(scope) if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign))]
    changed = True
    while changed:
        changed = False
        for node in assigns:
            value = node.value
            if value is None:
                continue
            src = ast.unparse(value)
            if (_names(value) & tainted) or any(s in src for s in TAINT_SOURCES):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    for name in _names(t):
                        if name not in tainted:
                            tainted.add(name)
                            changed = True
    return tainted


def _is_constant_name(ctx: CodeContext, name: str) -> bool:
    """UPPER_CASE names, or module-level names bound to a literal."""
    if name.isupper():
        return True
    if ctx.tree is None:
        return False
    for node in ctx.tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            if any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                return True
    return False


def _dynamic_parts(expr: ast.AST) -> list[ast.AST]:
    """Pieces of a string-building expression that are NOT literal text."""
    parts: list[ast.AST] = []
    for node in ast.walk(expr):
        if isinstance(node, ast.JoinedStr):
            parts += [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
        elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            for side in (node.left, node.right):
                if not isinstance(side, (ast.Constant, ast.BinOp, ast.JoinedStr)):
                    parts.append(side)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "format":
            parts += list(node.args) + [k.value for k in node.keywords]
    return parts


def _context_words(ctx: CodeContext) -> str:
    """Function name + docstring-free text of the flagged statement."""
    bits = [ctx.func_name or "", ctx.flagged_text()]
    for stmt in _nodes_on_line(ctx, (ast.Assign, ast.Return, ast.Expr)):
        bits.append(ast.unparse(stmt))
        break
    return " ".join(bits)


def _result(ctx, verdict, confidence, explanation, fix="", evidence=None) -> TriageResult:
    f = ctx.finding
    return TriageResult(
        finding=f, verdict=verdict, confidence=confidence, explanation=explanation,
        engine="heuristic", suggested_fix=fix,
        evidence_lines=evidence or list(range(f.start_line, f.end_line + 1)),
        context_excerpt=ctx.enclosing_excerpt() if ctx.found else "",
    )


TP, FP, NR = Verdict.TRUE_POSITIVE, Verdict.FALSE_POSITIVE, Verdict.NEEDS_REVIEW
HIGH, MED, LOW = Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW


# --------------------------------------------------------------------------
# Rules, one function per family of scanner rules
# --------------------------------------------------------------------------

def sql_injection(ctx: CodeContext) -> TriageResult:
    exprs = _nodes_on_line(ctx, (ast.JoinedStr, ast.BinOp, ast.Call))
    parts = []
    for e in exprs:
        parts += _dynamic_parts(e)
    names = set().union(*(_names(p) for p in parts)) if parts else set()
    tainted = _tainted(ctx) & names

    if tainted:
        v = ", ".join(sorted(tainted))
        return _result(ctx, TP, HIGH,
            f"Outside input ({v}) is pasted directly into the SQL text. An attacker "
            f"can end the string early and add their own SQL.",
            "Use a placeholder (? or %s) and pass the value separately, e.g. "
            "cur.execute('... WHERE name = ?', (name,)).")
    if names and all(_is_constant_name(ctx, n) for n in names):
        params_passed = _execute_has_params(ctx)
        extra = " The user's value is passed separately as a bound parameter." if params_passed else ""
        return _result(ctx, FP, HIGH if params_passed else MED,
            f"Only constants ({', '.join(sorted(names))}) are joined into the SQL "
            f"text; nothing the user controls reaches the query string.{extra}")
    if not parts:
        return _result(ctx, FP, MED,
            "The query is built from literal text only; there is no variable to inject.")
    return _result(ctx, NR, LOW,
        "The query is built from variables whose origin couldn't be traced "
        f"({', '.join(sorted(names)) or 'expressions'}). Check where they come from.")


def _execute_has_params(ctx: CodeContext) -> bool:
    scope = _scope(ctx)
    if scope is None:
        return False
    for node in ast.walk(scope):
        if isinstance(node, ast.Call) and _call_name(node).endswith(("execute", "executemany")):
            if len(node.args) >= 2 or node.keywords:
                return True
    return False


def shell_injection(ctx: CodeContext) -> TriageResult:
    calls = [c for c in _nodes_on_line(ctx, (ast.Call,))
             if re.search(r"subprocess|os\.(system|popen)|Popen|check_output|check_call|\brun$|\bcall$",
                          _call_name(c))]
    if not calls or not calls[0].args:
        return _result(ctx, NR, LOW, "Couldn't find the command being run on this line.")
    cmd = calls[0].args[0]
    if isinstance(cmd, ast.Constant):
        return _result(ctx, FP, HIGH,
            f"The shell command is a fixed string ({cmd.value!r}); no outside input "
            "can change it.",
            "Optional hardening: pass a list and drop shell=True.")
    tainted = _tainted(ctx) & _names(cmd)
    if tainted:
        return _result(ctx, TP, HIGH,
            f"Outside input ({', '.join(sorted(tainted))}) is inserted into a shell "
            "command. Characters like ; or && let an attacker run extra commands.",
            "Pass arguments as a list without shell=True, e.g. "
            "subprocess.run(['ping', '-c', '1', host]), and validate the input.")
    return _result(ctx, NR, MED,
        "The command is built from variables whose origin couldn't be traced.")


def partial_path(ctx: CodeContext) -> TriageResult:
    return _result(ctx, NR, LOW,
        "The program is started by name (e.g. 'df') rather than full path, so it "
        "relies on PATH. Usually harmless on servers you control; risky if an "
        "attacker can change PATH or the working directory.",
        "Use the full path (e.g. /usr/bin/df) if this runs in an untrusted environment.")


def hardcoded_password(ctx: CodeContext) -> TriageResult:
    strings = [n for n in _nodes_on_line(ctx, (ast.Constant,)) if isinstance(n.value, str)]
    value = strings[0].value if strings else None
    if value is not None and PLACEHOLDER.match(value.strip()):
        return _result(ctx, FP, HIGH,
            f"The value is an empty string or placeholder ({value!r}), not a real secret.")
    if ctx.is_test_file:
        return _result(ctx, FP, MED,
            "This is a dummy credential inside a test file, not a production secret.")
    if value is not None and len(value) < 4:
        return _result(ctx, NR, LOW, "Very short value; probably not a real secret, but check.")
    return _result(ctx, TP, MED,
        "A real-looking secret is written into the source code. Anyone with access "
        "to the repository (or its history) can read it.",
        "Load it from an environment variable or secret manager, and rotate the "
        "exposed value.")


def weak_random(ctx: CodeContext) -> TriageResult:
    words = _context_words(ctx)
    if ctx.is_test_file:
        return _result(ctx, FP, MED, "Randomness inside tests is not a security concern.")
    if SECURITY_WORDS.search(words):
        return _result(ctx, TP, HIGH,
            "The predictable `random` module is used to make something "
            "security-sensitive (a token, password or key). An attacker who sees a "
            "few outputs can predict the next ones.",
            "Use the `secrets` module, e.g. secrets.token_urlsafe(32).")
    if BENIGN_WORDS.search(words):
        return _result(ctx, FP, MED,
            "Randomness is used for something harmless (shuffling, sampling, "
            "display); predictability doesn't matter here.")
    return _result(ctx, NR, LOW, "Can't tell what this random value is used for.")


def weak_hash(ctx: CodeContext) -> TriageResult:
    words = _context_words(ctx)
    if SECURITY_WORDS.search(words):
        return _result(ctx, TP, HIGH,
            "MD5/SHA1 is used to protect something sensitive (a password, token or "
            "signature). These hashes are fast to crack and collide.",
            "For passwords use bcrypt/argon2 (or hashlib.scrypt); for signatures "
            "use hmac with sha256.")
    if BENIGN_WORDS.search(words):
        return _result(ctx, FP, MED,
            "The hash is only used as an identifier (cache key, checksum, "
            "filename), not to protect secrets.",
            "Add usedforsecurity=False to make the intent explicit and silence the scanner.")
    return _result(ctx, NR, LOW, "Can't tell what this hash protects.")


def deserialization(ctx: CodeContext) -> TriageResult:
    calls = _nodes_on_line(ctx, (ast.Call,))
    names = set().union(*(_names(a) for c in calls for a in c.args)) if calls else set()
    tainted = _tainted(ctx) & names
    if tainted:
        return _result(ctx, TP, HIGH,
            f"Data that comes from outside ({', '.join(sorted(tainted))}) is "
            "unpickled. A crafted pickle runs arbitrary code when loaded.",
            "Never unpickle untrusted data; use JSON, or sign the data with hmac "
            "and verify before loading.")
    return _result(ctx, NR, MED,
        "Unpickling is only dangerous if the bytes can come from an attacker; "
        "their origin couldn't be traced here.")


def import_only(ctx: CodeContext) -> TriageResult:
    return _result(ctx, FP, MED,
        "This only flags an `import`. Importing a module is not a vulnerability; "
        "each risky *use* of it is reported (and judged) separately.")


def no_cert_check(ctx: CodeContext) -> TriageResult:
    if ctx.is_test_file:
        return _result(ctx, FP, MED, "Certificate checks disabled inside a test.")
    return _result(ctx, TP, MED,
        "HTTPS certificate verification is turned off, so anyone on the network "
        "path can impersonate the server and read or alter the traffic.",
        "Remove verify=False; if you use a private CA, pass verify='/path/to/ca.pem'.")


def assert_used(ctx: CodeContext) -> TriageResult:
    if ctx.is_test_file:
        return _result(ctx, FP, HIGH,
            "`assert` inside a test file is exactly how tests are meant to work.")
    return _result(ctx, NR, LOW,
        "`assert` is removed when Python runs with -O. Fine for sanity checks; "
        "a problem only if it guards a security decision.")


def flask_debug(ctx: CodeContext) -> TriageResult:
    return _result(ctx, TP, MED,
        "Flask's debug mode exposes an interactive console that can run code. "
        "Dangerous if this ever runs anywhere reachable.",
        "Read debug from an environment variable that defaults to off.")


def bind_all(ctx: CodeContext) -> TriageResult:
    return _result(ctx, NR, MED,
        "Listening on 0.0.0.0 is normal inside a container, but on a laptop or VM "
        "it exposes the service to the whole network.")


def swallowed_exception(ctx: CodeContext) -> TriageResult:
    return _result(ctx, FP, LOW,
        "An exception is silently ignored. That is a code-quality smell, not an "
        "exploitable vulnerability on its own.")


RULES: dict[str, Callable[[CodeContext], TriageResult]] = {
    "B608": sql_injection,
    "B602": shell_injection, "B604": shell_injection, "B605": shell_injection,
    "B603": shell_injection,
    "B607": partial_path,
    "B105": hardcoded_password, "B106": hardcoded_password, "B107": hardcoded_password,
    "B311": weak_random,
    "B303": weak_hash, "B324": weak_hash,
    "B301": deserialization, "B302": deserialization,
    "B403": import_only, "B404": import_only, "B405": import_only, "B406": import_only,
    "B501": no_cert_check,
    "B101": assert_used,
    "B201": flask_debug,
    "B104": bind_all,
    "B110": swallowed_exception, "B112": swallowed_exception,
}
