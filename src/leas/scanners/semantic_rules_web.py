"""Web, configuration and authorization-shape detectors (A8 A9 A10 A12 A15 A16 A17 V3 V6 V8b V9)."""

from __future__ import annotations

import base64
import re

from tree_sitter import Node

from . import semantic_js as sj
from .semantic_rules import Ctx, callers_text, fn_text, is_dev_condition, js, scope_text
from .semantic_rules_auth import callee_texts


def _strings(m: sj.Module) -> list[Node]:
    return m.nodes("string", "template_string")


def _ancestors(node: Node):
    current = node.parent
    while current is not None:
        yield current
        current = current.parent


def _dev_gated(m: sj.Module, node: Node) -> bool:
    for parent in _ancestors(node):
        if parent.type in ("if_statement", "ternary_expression"):
            condition = parent.child_by_field_name("condition")
            if condition is not None and is_dev_condition(m.text(condition)):
                return True
        if parent.type == "binary_expression" and m.text(parent.child_by_field_name("operator")) == "&&":
            if is_dev_condition(m.text(parent.child_by_field_name("left"))):
                return True
        if parent.type in sj.FUNCTIONS:
            break
    return False


def _pair_key(m: sj.Module, pair: Node | None) -> str:
    if pair is None or pair.type != "pair":
        return ""
    return m.text(pair.child_by_field_name("key")).strip("'\"`")


def _enclosing_pair(node: Node) -> Node | None:
    for parent in _ancestors(node):
        if parent.type == "pair":
            return parent
        if parent.type in sj.FUNCTIONS or parent.type.endswith("statement"):
            return None
    return None


def _statement(node: Node) -> Node:
    current = node
    while current.parent is not None and current.parent.type not in ("program", "statement_block", "class_body",
                                                                      "switch_body", "export_statement"):
        current = current.parent
    return current


# ---- A8 CSP and matchers -------------------------------------------------------------------

_SCRIPT_DIRECTIVE = re.compile(r"(script-src(?:-elem)?|default-src)\b([^;]*)", re.I)
_NONCE = re.compile(r"'nonce-|'sha(256|384|512)-|'strict-dynamic'|nonce-\$|\bnonce\b", re.I)
_OTHER_DIRECTIVE = re.compile(r"\b(style|img|font|connect|media|frame|worker|object|child|manifest|form|prefetch)-src"
                              r"(-attr|-elem)?\b[^;]*$", re.I)
_SCRIPT_KEYS = ("scriptsrc", "defaultsrc", "scriptsrcelem")


def _aliased_directive(m: sj.Module, node: Node) -> tuple[str, Node] | None:
    """A source list bound to a variable (possibly one branch of a ternary) that is later used as a directive value."""
    branch = node.parent
    if branch is None or branch.type != "array":
        return None
    current = branch
    while current.parent is not None and current.parent.type in ("parenthesized_expression", "ternary_expression",
                                                                 "as_expression", "satisfies_expression"):
        current = current.parent
    holder = current.parent
    if holder is None or holder.type != "variable_declarator":
        return None
    name = m.text(holder.child_by_field_name("name"))
    scope = m.enclosing_function(node) or m.root
    for candidate in sj.walk(scope):
        if candidate.type == "pair":
            value = sj.strip(candidate.child_by_field_name("value"))
            if value is not None and value.type == "identifier" and m.text(value) == name:
                return _pair_key(m, candidate).lower().replace("-", ""), branch
        elif candidate.type == "shorthand_property_identifier" and m.text(candidate) == name:
            return name.lower().replace("-", "").replace("_", ""), branch
    return None


_TOOLING_PATH = re.compile(r"(^|/)(dev|scripts?|tools?|tooling|emergency|__tests__|tests?|e2e|fixtures|mocks?)(/|$)"
                           r"|\.(test|spec|stories)\.[cm]?[jt]sx?$", re.I)


def _tooling_path(m: sj.Module) -> bool:
    """Dev-only, test or operator tooling files (framework config files such as next.config.js are not tooling)."""
    return bool(_TOOLING_PATH.search(m.name))


_NONCE_TOKEN = re.compile(r"'nonce-|nonce-\$\{|'sha(256|384|512)-", re.I)
_TOKEN_TESTS = ("startsWith", "endsWith", "includes", "indexOf", "test", "match", "search", "replace", "replaceAll",
                "filter", "split", "delete", "splice", "some", "every", "find", "findIndex")
_LIST_ADD = ("push", "unshift", "concat", "add", "splice")


def _norm_directive(name: str) -> str:
    return name.strip("'\"`").lower().replace("-", "").replace("_", "")


def _directive_of(m: sj.Module, expr: Node | None, depth: int = 0) -> str | None:
    """The CSP directive a source-list expression denotes: `d['script-src']`, `d.get('script-src')`, `scriptSrc`."""
    expr = sj.strip(expr)
    if expr is None or depth > 3:
        return None
    if expr.type == "subscript_expression":
        value = sj.string_value(m, expr.child_by_field_name("index"))
        return _norm_directive(value) if value else None
    if expr.type == "member_expression":
        return _norm_directive(m.text(expr.child_by_field_name("property")))
    if expr.type == "call_expression" and m.callee_name(expr) in ("get", "getDirective"):
        args = m.args(expr)
        value = sj.string_value(m, args[0]) if args else None
        return _norm_directive(value) if value else None
    if expr.type == "identifier":
        binding = m.resolve(expr)
        if binding is not None and binding.kind == "decl" and binding.node is not None and not binding.path:
            inner = _directive_of(m, binding.node, depth + 1)
            if inner:
                return inner
        return _norm_directive(m.text(expr))
    return None


def _imperative_directive(m: sj.Module, node: Node) -> str | None:
    """Directive an `'unsafe-inline'` token is added to by push/concat/spread/set/assignment or a Map entry."""
    for parent in _ancestors(node):
        if parent.type in sj.FUNCTIONS or parent.type.endswith("statement") and parent.type != "expression_statement":
            return None
        if parent.type == "array":
            entry = parent.parent
            if entry is not None and entry.type == "array" and len(entry.named_children) == 2 and entry.named_children[1] == parent:
                key = sj.literal_string(m, entry.named_children[0])
                if key:
                    return _norm_directive(key)
            for child in parent.named_children:
                if child.type == "spread_element":
                    found = _directive_of(m, child.named_children[0] if child.named_children else None)
                    if found:
                        return found
        if parent.type == "call_expression":
            callee = sj.strip(m.callee(parent))
            name = m.callee_name(parent)
            if name in _LIST_ADD and callee is not None and callee.type == "member_expression":
                found = _directive_of(m, callee.child_by_field_name("object"))
                if found:
                    return found
            if name in ("set", "setDirective", "append"):
                args = m.args(parent)
                value = sj.string_value(m, args[0]) if args else None
                if value:
                    return _norm_directive(value)
        if parent.type == "assignment_expression":
            return _directive_of(m, parent.child_by_field_name("left"))
        if parent.type == "variable_declarator":
            return _norm_directive(m.text(parent.child_by_field_name("name")))
        if parent.type == "expression_statement":
            return None
    return None


def _additive_nonce(m: sj.Module, node: Node) -> bool:
    """A nonce/hash token that is added to a source list (not one being tested for, filtered out or replaced)."""
    if not _NONCE_TOKEN.search(m.text(node)):
        return False
    for parent in _ancestors(node):
        if parent.type == "call_expression" and m.callee_name(parent) in _TOKEN_TESTS:
            return False
        if parent.type in ("binary_expression",) and m.text(parent.child_by_field_name("operator")) in ("===", "!==", "==", "!="):
            return False
        if parent.type.endswith("statement") and parent.type != "expression_statement":
            break
    return True


def _nonce_removal(m: sj.Module, node: Node) -> bool:
    text = m.text(node)
    return bool(re.search(r"nonce", text, re.I)) and bool(
        re.search(r"\.(filter|replace|replaceAll|splice|delete)\s*\(|\bdelete\b", text))


def _block_of(node: Node) -> Node | None:
    for parent in _ancestors(node):
        if parent.type in ("statement_block", "program", "switch_case", "switch_default"):
            return parent
    return None


def _nonce_on_path(m: sj.Module, node: Node) -> bool:
    """A nonce/hash is added to the script directive on the same control path as `node` and not stripped later."""
    statement = _statement(node)
    # Added in the same call/array as 'unsafe-inline'.
    container = node.parent
    if container is not None and any(_additive_nonce(m, s) for s in sj.walk(container)
                                     if s.type in ("string", "template_string")):
        return True
    path_blocks = [a for a in _ancestors(node) if a.type in ("statement_block", "program", "switch_case")]
    scope = m.enclosing_function(node) or m.root
    removal_at = -1
    for candidate in sj.walk(scope):
        if candidate.type != "expression_statement" and candidate.type != "lexical_declaration":
            continue
        if candidate.start_byte > statement.start_byte or _block_of(candidate) not in path_blocks:
            continue
        if _nonce_removal(m, candidate) and re.search(r"script", m.text(candidate), re.I):
            removal_at = max(removal_at, candidate.end_byte)
    for scope_node in ([scope] if scope is m.root else [scope, m.root]):
        for candidate in sj.walk(scope_node):
            if candidate.type not in ("string", "template_string") or not _additive_nonce(m, candidate):
                continue
            if candidate.start_byte <= removal_at:
                continue
            block = _block_of(candidate)
            if scope_node is m.root and scope is not m.root:
                if block is not m.root:
                    continue
            elif block not in path_blocks:
                continue
            if _imperative_directive(m, candidate) in _SCRIPT_KEYS or _pair_key(m, _enclosing_pair(candidate)).lower().replace("-", "") in _SCRIPT_KEYS:
                return True
    return False


@js
def csp_unsafe_inline(ctx: Ctx, m: sj.Module) -> None:
    if _tooling_path(m):
        return
    for node in _strings(m):
        raw = m.text(node)
        if "unsafe-inline" not in raw:
            continue
        if _dev_gated(m, node):
            continue
        pair = _enclosing_pair(node)
        key = _pair_key(m, pair).lower().replace("-", "")
        flagged = False
        alias = _aliased_directive(m, node) if pair is None else None
        imperative = _imperative_directive(m, node) if pair is None and alias is None else None
        if sj.literal_string(m, node) is not None and (sj.literal_string(m, node) or "").strip("' ") != "unsafe-inline":
            imperative = None
        if imperative is not None and imperative in _SCRIPT_KEYS:
            flagged = not _nonce_on_path(m, node)
        elif imperative is not None and re.fullmatch(r"(style|img|font|connect|media|frame|worker|object|child)src\w*", imperative):
            flagged = False
        elif key in _SCRIPT_KEYS:
            container = pair.child_by_field_name("value") if pair is not None else node
            if not _NONCE.search(m.text(container)):
                flagged = True
        elif alias is not None and alias[0] in _SCRIPT_KEYS:
            flagged = not _NONCE.search(m.text(alias[1]))
        else:
            statement_text = m.text(_statement(node))
            variants = [raw] + sj.string_variants(m, node)
            for variant in variants:
                for match in _SCRIPT_DIRECTIVE.finditer(variant):
                    directive, values = match.group(1).lower(), match.group(2)
                    if "unsafe-inline" not in values or _NONCE.search(values):
                        continue
                    if directive == "default-src" and re.search(r"script-src", statement_text, re.I):
                        continue
                    flagged = True
            if not flagged and not _OTHER_DIRECTIVE.search(raw.split("unsafe-inline")[0]):
                # A bare 'unsafe-inline' fragment appended to a script directive elsewhere in the statement.
                if re.search(r"script-src", statement_text, re.I) and not _SCRIPT_DIRECTIVE.search(raw) and not _NONCE.search(statement_text):
                    if re.search(r"script", m.text(node.parent) + m.text(pair) if pair else m.text(node.parent), re.I) or key in ("script",):
                        flagged = True
        if flagged:
            ctx.hit("leas-csp-unsafe-inline", m, node, "literal:csp-policy", "header:content-security-policy")


_LOOKAHEAD = re.compile(r"\(\?!([^()]*(?:\([^()]*\)[^()]*)*)\)")
_EXCLUSION_PATTERN = re.compile(r"^\^?\\?/.*\(\?!")
_GATE_ACTION = re.compile(r"NextResponse\.(redirect|next|rewrite)|\bredirect\s*\(|\bnext\s*\(\s*\)|status\(\s*40[13]|"
                          r"\b40[13]\b|unauthori[sz]ed|forbidden|sign_?in\b|/login|requireAuth|authenticate|"
                          r"getToken|getSession|verify\w*Token|isAuthenticated", re.I)
_ACCESS_NAME = re.compile(r"public|protected|private|auth|guest|anon|bypass|skip|exclude|allow|ignore|whitelist|"
                          r"unprotected|guarded|secure|restricted|login", re.I)


def _exclusion_shadows(alternative: str) -> bool:
    """An exclusion alternative that also excludes unrelated routes sharing its prefix (`api` excludes `/apix`)."""
    alt = alternative.strip()
    if not alt or alt.endswith(("/", "$", "\\/", ")")):
        return False
    # Dotted file names (favicon.ico, robots.txt) and multi-segment prefixes (_next/static) do not shadow route subtrees.
    if re.search(r"\\\.\w+$|\.[A-Za-z0-9]{2,12}$", alt) or re.search(r"\w/\w", alt.replace("\\/", "/")):
        return False
    return True


def _path_regex_open(pattern: str) -> bool:
    """A path regex that is missing its start anchor or whose last segment is not terminated."""
    if not pattern.startswith("^"):
        return True
    tail = re.sub(r"(\.\*|\.\+|\(\.\*\)|\(\.\+\))$", "", pattern)
    if tail != pattern:
        return not tail.endswith(("/", "\\/"))
    return not (pattern.endswith(("$", "/", "\\/", "$)", "\\b")) or re.search(r"\((\?:)?\\?/\|\$\)\??$", pattern))


def _regex_holder(node: Node) -> Node:
    current = node
    while current.parent is not None and current.parent.type in ("array", "parenthesized_expression", "as_expression",
                                                                 "satisfies_expression", "new_expression", "arguments"):
        current = current.parent
    return current


def _gates_access(m: sj.Module, regex: Node) -> bool:
    """The regex result decides middleware execution, authentication, a redirect or a public/protected branch."""
    holder = _regex_holder(regex)
    names: list[str] = []
    declarator = holder.parent
    if declarator is not None and declarator.type == "variable_declarator":
        names.append(m.text(declarator.child_by_field_name("name")))
    sites: list[Node] = []
    if holder.parent is not None and holder.parent.type == "member_expression":
        call = holder.parent.parent
        if call is not None and call.type == "call_expression":
            sites.append(call)
    for call in m.calls():
        if call.type != "call_expression" or m.callee_name(call) not in ("test", "match", "exec", "matchAll", "search"):
            continue
        statement_text = m.text(_statement(call))
        if any(re.search(rf"\b{re.escape(n)}\b", statement_text) for n in names):
            sites.append(call)
    for site in sites:
        if not re.search(r"(path|url|route|href|location|pathname)", m.text(site), re.I):
            continue
        fn = m.enclosing_function(site)
        child = site
        for parent in _ancestors(site):
            if parent.type in ("if_statement", "ternary_expression") and child == parent.child_by_field_name("condition"):
                branches = [parent.child_by_field_name(f) for f in ("consequence", "alternative")]
                if any(b is not None and _GATE_ACTION.search(m.text(b)) for b in branches):
                    return True
            if parent.type == "variable_declarator":
                bound = m.text(parent.child_by_field_name("name"))
                scope = m.enclosing_function(parent)
                if _ACCESS_NAME.search(bound) and _GATE_ACTION.search(m.text(scope) if scope is not None else m.text(m.root)):
                    return True
            if parent.type == "return_statement" and fn is not None and _ACCESS_NAME.search(m.function_name(fn) or ""):
                return True
            if parent.type in ("statement_block", "class_body"):
                if parent.parent is not None and parent.parent.type in sj.FUNCTIONS and parent.parent is not fn:
                    break
            child = parent
    return bool(names) and any(_ACCESS_NAME.search(n) for n in names) and bool(
        _GATE_ACTION.search(m.text(m.root))) and bool(sites)


@js
def unanchored_matchers(ctx: Ctx, m: sj.Module) -> None:
    if _tooling_path(m):
        return
    for node in _strings(m):
        value = sj.literal_string(m, node) or ""
        pair = _enclosing_pair(node)
        in_matcher = pair is not None and _pair_key(m, pair) == "matcher"
        if not in_matcher:
            # Exclusion matchers exported or bound under any name (`export const guardMatcher = ['/((?!api).*)']`).
            if not _EXCLUSION_PATTERN.search(value) or not re.search(r"\.\*\)*\$?$", value):
                continue
            holder = _regex_holder(node)
            if holder.parent is None or holder.parent.type not in ("variable_declarator", "pair", "arguments"):
                continue
        for match in _LOOKAHEAD.finditer(value):
            for alternative in match.group(1).split("|"):
                if not _exclusion_shadows(alternative):
                    continue
                ctx.hit("leas-unanchored-path-matcher", m, node, f"literal:matcher-exclusion:{alternative.strip()}",
                        "middleware-matcher")
                break
    for regex in m.nodes("regex"):
        pattern = m.text(regex.child_by_field_name("pattern"))
        if not pattern.startswith(("^\\/", "^/", "\\/", "/")) or not _path_regex_open(pattern):
            continue
        if "(?!" in pattern:
            continue
        if not _gates_access(m, regex):
            continue
        ctx.hit("leas-unanchored-path-matcher", m, regex, "literal:path-regex", "path-authorization-bypass-check")
    for call in m.nodes("new_expression"):
        if m.text(call.child_by_field_name("constructor")) != "RegExp":
            continue
        args = call.child_by_field_name("arguments")
        first = args.named_children[0] if args is not None and args.named_children else None
        pattern = sj.string_value(m, first) if first is not None else None
        if pattern is None or "(?!" in pattern:
            continue
        pattern = pattern.replace("\\\\", "\\")
        if not pattern.startswith(("^\\/", "^/", "\\/", "/")) or not _path_regex_open(pattern):
            continue
        if not _gates_access(m, call):
            continue
        ctx.hit("leas-unanchored-path-matcher", m, call, "literal:path-regex", "path-authorization-bypass-check")


# ---- A9 HTML email injection -----------------------------------------------------------------

_HTML = re.compile(r"<(p|div|h[1-6]|table|tr|td|span|a|b|strong|em|br|li|ul|body|html|img|pre|blockquote)\b", re.I)
_ESCAPE_CALL = re.compile(r"escape|sanitiz|encode|purify|esc\b|htmlEscape|xss|entities|safeHtml|clean", re.I)
_MAIL_CONTEXT = re.compile(r"sendMail|sendEmail|send\w*Mail|\bmail\w*\.send|transporter|nodemailer|resend|sgMail|"
                           r"postmark|mailgun|\bhtml\s*:|emails?\.send|ses\.|SendEmailCommand|mailer", re.I)
_NUMERIC_NAME = re.compile(r"(count|amount|total|price|qty|quantity|number|num|year|id|url|link|href|date|time)$", re.I)
_STRIP_SCRIPT = re.compile(r"replace(All)?\(\s*/[^/]*<\\?/?\s*script", re.I)


def _resolve_fn(m: sj.Module, callee: Node | None) -> tuple[sj.Module, Node] | None:
    """resolve_function, plus functions destructured from a local `require()` call."""
    resolved = m.resolve_function(callee)
    if resolved is not None:
        return resolved
    callee = sj.strip(callee)
    if callee is None or callee.type != "identifier":
        return None
    binding = m.resolve(callee)
    if binding is None or binding.kind != "decl" or binding.node is None or not binding.path:
        return None
    init = sj.strip(binding.node)
    if init is None or init.type != "call_expression" or m.callee_text(init) != "require":
        return None
    args = m.args(init)
    spec = sj.literal_string(m, args[0]) if args else None
    other = m.project.import_module(m, spec) if spec else None
    target = other.top_function(binding.path[-1]) if other is not None else None
    return (other, target) if target is not None else None


def _email_context(ctx: Ctx, m: sj.Module, node: Node) -> bool:
    text = scope_text(m, node)
    if _MAIL_CONTEXT.search(text):
        return True
    if _MAIL_CONTEXT.search(callers_text(ctx, m, node)):
        return True
    # The HTML is passed to a local helper that sends it as mail.
    for parent in _ancestors(node):
        if parent.type == "arguments" and parent.parent is not None and parent.parent.type == "call_expression":
            resolved = _resolve_fn(m, m.callee(parent.parent))
            if resolved is not None and _MAIL_CONTEXT.search(resolved[0].text(resolved[1])):
                return True
        if parent.type in sj.FUNCTIONS:
            break
    return bool(re.search(r"(mail|email)", m.name, re.I)) and bool(_MAIL_CONTEXT.search(m.text(m.root)))


def _html_operands(m: sj.Module, node: Node) -> list[Node] | None:
    """Interpolated operands of a `+` concatenation that contains an HTML literal."""
    leaves: list[Node] = []
    stack = [node]
    while stack:
        current = sj.strip(stack.pop())
        if current is None:
            continue
        if current.type == "binary_expression" and m.text(current.child_by_field_name("operator")) == "+":
            stack.append(current.child_by_field_name("right"))
            stack.append(current.child_by_field_name("left"))
        else:
            leaves.append(current)
    if not any(leaf.type in ("string", "template_string") and _HTML.search(m.text(leaf)) for leaf in leaves):
        return None
    return [leaf for leaf in leaves if leaf.type not in ("string", "template_string")]


_ESCAPER_NAME = re.compile(r"^(esc|e|h)$|^esc(?=[A-Z_]|$)|[a-z]Esc(ape)?(?=[A-Z_]|$)|[Ee]scape|[Ee]ncode\w*(Html|HTML)|"
                           r"(html|Html|HTML)\w*(Esc|Encode|esc|encode)|[Ss]anitiz|[Pp]urify|^he\.(encode|escape)$|"
                           r"[Ee]ntities|[Xx]ss")


def _escaper(m: sj.Module, call: Node, depth: int = 0) -> bool:
    """A call to an HTML escaping helper, by name or because its body replaces `<` and `&`/`>` with entities."""
    callee_text = m.callee_text(call)
    if _ESCAPER_NAME.search(m.callee_name(call)) or _ESCAPER_NAME.search(callee_text):
        return True
    resolved = _resolve_fn(m, m.callee(call))
    if resolved is None:
        return False
    other, target = resolved
    body = other.text(target)
    module_text = other.text(other.root)
    if "&lt;" in body and ("&amp;" in body or "&gt;" in body):
        return True
    if re.search(r"\.replace(All)?\(", body) and "&lt;" in module_text and ("&amp;" in module_text or "&gt;" in module_text):
        return True
    if depth < 2:
        # A thin wrapper around another escaper.
        for inner in sj.walk(target):
            if inner.type == "call_expression" and inner is not call and _escaper(other, inner, depth + 1):
                returned = [other.text(r) for r in other.returns(target)]
                if any(other.text(inner) in r for r in returned):
                    return True
    return False


_NUMBER_FORMATTER = re.compile(r"^(?:format|fmt|to)\w*(?:Price|Currency|Amount|Money|Number|Cents|Total|Cost|Percent\w*|"
                               r"Decimal|Sum|Fee|Balance)$|^(?:Price|Currency|Money)(?:Format\w*)?$", re.I)
_NUMBER_CALLS = {"Number", "parseInt", "parseFloat", "toFixed", "toPrecision", "round", "floor", "ceil", "abs", "min", "max",
                 "trunc", "sign", "pow", "sqrt", "getFullYear", "getTime", "valueOf"}


def _numeric_expr(m: sj.Module, expr: Node | None, depth: int = 0) -> bool:
    """An expression that always yields a number or a formatted number (no attacker-chosen markup)."""
    expr = sj.strip(expr)
    if expr is None or depth > 4:
        return False
    if expr.type == "number":
        return True
    if expr.type == "unary_expression":
        return m.text(expr.child_by_field_name("operator")) in ("-", "+", "~") or _numeric_expr(
            m, expr.child_by_field_name("argument"), depth + 1)
    if expr.type == "binary_expression":
        op = m.text(expr.child_by_field_name("operator"))
        if op in ("*", "/", "-", "%", "**", "|", "&", "^", "<<", ">>", ">>>"):
            return True
        if op in ("+", "??", "||"):
            return all(_numeric_expr(m, expr.child_by_field_name(f), depth + 1) for f in ("left", "right"))
        return False
    if expr.type == "ternary_expression":
        return all(_numeric_expr(m, expr.child_by_field_name(f), depth + 1) for f in ("consequence", "alternative"))
    if expr.type == "identifier":
        binding = m.resolve(expr)
        if binding is not None and binding.kind == "decl" and binding.node is not None and not binding.path:
            return _numeric_expr(m, binding.node, depth + 1)
        return False
    if expr.type != "call_expression":
        return False
    name = m.callee_name(expr)
    callee = sj.strip(m.callee(expr))
    receiver = callee.child_by_field_name("object") if callee is not None and callee.type == "member_expression" else None
    if name in _NUMBER_CALLS or _NUMBER_FORMATTER.search(name):
        return True
    if name == "toLocaleString" and receiver is not None:
        return _numeric_expr(m, receiver, depth + 1) or bool(_NUMERIC_NAME.search(m.text(receiver).strip("() ")))
    if name == "format" and receiver is not None:
        text = m.text(receiver)
        if "NumberFormat" in text:
            return True
        receiver = sj.strip(receiver)
        if receiver is not None and receiver.type == "identifier":
            binding = m.resolve(receiver)
            return binding is not None and binding.node is not None and "NumberFormat" in m.text(binding.node)
        return False
    if name == "reduce" and len(m.args(expr)) > 1:
        return _numeric_expr(m, m.args(expr)[1], depth + 1)
    resolved = _resolve_fn(m, callee)
    if resolved is not None:
        other, target = resolved
        returns = other.returns(target)
        body = target.child_by_field_name("body")
        if body is not None and body.type != "statement_block":
            returns = [body]
        return bool(returns) and all(_numeric_expr(other, r, depth + 1) for r in returns)
    return False


def _escaped_expr(m: sj.Module, expr: Node | None, depth: int = 0) -> bool:
    expr = sj.strip(expr)
    if expr is None or depth > 4:
        return False
    if _numeric_expr(m, expr):
        return True
    if expr.type == "call_expression":
        if _escaper(m, expr):
            return True
        callee = sj.strip(m.callee(expr))
        name = m.callee_name(expr)
        if callee is not None and callee.type == "member_expression" and name in ("join", "trim", "toString"):
            return _escaped_expr(m, callee.child_by_field_name("object"), depth + 1)
        if name in ("map", "flatMap") and m.args(expr):
            cb = sj.strip(m.args(expr)[0])
            if cb is not None and cb.type in sj.FUNCTIONS:
                body = cb.child_by_field_name("body")
                results = [body] if body is not None and body.type != "statement_block" else m.returns(cb)
                return bool(results) and all(_escaped_expr(m, r, depth + 1) for r in results)
        return False
    if expr.type == "identifier":
        binding = m.resolve(expr)
        if binding is not None and binding.kind == "decl" and binding.node is not None and not binding.path:
            return _escaped_expr(m, binding.node, depth + 1)
        return False
    if expr.type == "template_string":
        subs = [s.named_children[0] for s in expr.named_children if s.type == "template_substitution" and s.named_children]
        return all(_escaped_expr(m, s, depth + 1) or _NUMERIC_NAME.search(m.text(s)) for s in subs)
    if expr.type == "binary_expression" and m.text(expr.child_by_field_name("operator")) == "+":
        return all(_escaped_expr(m, expr.child_by_field_name(f), depth + 1) for f in ("left", "right"))
    if expr.type in ("string", "number"):
        return True
    if expr.type == "ternary_expression":
        return all(_escaped_expr(m, expr.child_by_field_name(f), depth + 1) for f in ("consequence", "alternative"))
    return False


@js
def html_email(ctx: Ctx, m: sj.Module) -> None:
    prov = ctx.prov(m)

    def check(expr: Node, holder: Node) -> None:
        expr_text = m.text(expr)
        if _ESCAPE_CALL.search(expr_text) or re.search(r"^\s*(Number|String\(Number|\w+\.toFixed|format\w*Currency)", expr_text):
            return
        if _escaped_expr(m, expr):
            return
        last = re.split(r"[.\[\]()?]+", expr_text.strip("() "))
        last_name = [p for p in last if p][-1] if any(last) else expr_text
        if _NUMERIC_NAME.search(last_name) or expr.type in ("call_expression",) and not re.search(r"join|map", expr_text):
            return
        labels = prov.of(expr)
        if "escaped" in labels or not (sj.user_controlled(labels) or any(l.startswith("param:") for l in labels)):
            return
        if labels <= {"literal", "number", "boolean"}:
            return
        if not _email_context(ctx, m, holder):
            return
        ctx.hit("leas-html-email-injection", m, expr, sj.source_label(labels, "param"), "email:html-body", labels)

    for node in m.nodes("template_string"):
        raw = m.text(node)
        if not _HTML.search(raw):
            continue
        for sub in node.named_children:
            if sub.type != "template_substitution" or not sub.named_children:
                continue
            check(sub.named_children[0], node)
    for node in m.nodes("binary_expression"):
        if m.text(node.child_by_field_name("operator")) != "+":
            continue
        parent = node.parent
        while parent is not None and parent.type == "parenthesized_expression":
            parent = parent.parent
        if parent is not None and parent.type == "binary_expression" and m.text(parent.child_by_field_name("operator")) == "+":
            continue
        for operand in _html_operands(m, node) or []:
            check(operand, node)
    for call in m.calls():
        if call.type != "call_expression" or not _STRIP_SCRIPT.search(m.text(call)):
            continue
        fn = m.enclosing_function(call)
        body = m.text(fn) if fn is not None else ""
        if re.search(r"&lt;|&amp;|&quot;|escape|<\]|\[<>", body):
            continue
        if fn is not None and (_MAIL_CONTEXT.search(m.text(m.root)) or any(
                _MAIL_CONTEXT.search(caller.text(caller.root)) for caller, _ in m.callers(fn))):
            ctx.hit("leas-html-email-injection", m, call, "param:html", "email:script-only-sanitizer")


# ---- A10 crypto failure modes ------------------------------------------------------------------

_DECRYPT_NAME = re.compile(r"decrypt|decipher|unseal|decode\w*Secret|open\w*Box|unprotect", re.I)


@js
def crypto_failure(ctx: Ctx, m: sj.Module) -> None:
    for fn in m.functions():
        name = m.function_name(fn)
        if not _DECRYPT_NAME.search(name):
            continue
        params = [m.text(m.param_pattern(p)) for p in m.parameters(fn)]
        params = [p for p in params if re.match(r"^\w+$", p)]
        for ret in m.returns(fn):
            value = sj.strip(ret)
            ret_text = m.text(value).strip()
            in_catch = any(a.type == "catch_clause" for a in _ancestors(ret) if m.enclosing_function(ret) == fn)
            returns_input = ret_text in params or any(re.fullmatch(rf"{re.escape(p)}(\.\w+)?", ret_text) for p in params)
            if not returns_input and value is not None and value.type in ("binary_expression", "template_string"):
                # A failure marker concatenated with the undecrypted input.
                returns_input = in_catch and any(
                    n.type == "identifier" and m.text(n) in params for n in sj.walk(value))
            returns_literal = (value is not None and in_catch and value.type in ("string", "template_string")
                               and m.text(value)[1:-1].strip() != "")
            if returns_input and not in_catch and _input_shape_guard(m, ret, fn, params):
                continue
            if returns_input and _in_guard_or_catch(ret, fn) or returns_literal:
                ctx.hit("leas-crypto-failure-mode", m, ret, f"param:{ret_text[:40]}", f"return:{name}-passthrough")
    for call in m.calls():
        name = m.callee_name(call)
        if name not in ("createDecipheriv", "createCipheriv"):
            continue
        args = m.args(call)
        algo = " ".join(sj.string_variants(m, args[0])) if args else ""
        if "gcm" not in algo.lower() and "gcm" not in m.text(args[0]).lower() if args else True:
            continue
        if name == "createCipheriv":
            continue
        if len(args) >= 4 and "authTagLength" in m.text(args[3]):
            continue
        if len(args) >= 4 and _options_pin_tag(m, args[3]):
            continue
        scope = fn_text(m, call)
        if re.search(r"\.length\s*!==?\s*16|authTagLength|tagLength\s*[!=<>]", scope):
            continue
        if _tag_length_checked(m, call):
            continue
        ctx.hit("leas-crypto-failure-mode", m, call, "param:auth-tag", "crypto:gcm-decipher-unpinned-tag")


_SHAPE_ATOM = re.compile(r"!\s*(?P<a>\w+)|(?P<b>\w+)\s*(===?|!==?)\s*(null|undefined|''|\"\")|(null|undefined)\s*(===?|!==?)\s*(?P<c>\w+)|"
                         r"typeof\s+(?P<d>\w+)\s*(===?|!==?)\s*['\"]\w+['\"]|!\s*Buffer\.isBuffer\(\s*(?P<e>\w+)\s*\)|"
                         r"(?P<f>\w+)\.length\s*(===?\s*0|<\s*1)|!\s*\(?\s*(?P<g>\w+)\s*instanceof\s+\w+\s*\)?")


def _input_shape_guard(m: sj.Module, ret: Node, fn: Node, params: list[str]) -> bool:
    """`if (!value || typeof value !== 'string') return value;` before any decryption: not a failure passthrough."""
    statement = None
    for parent in _ancestors(ret):
        if parent == fn:
            break
        if parent.type in ("try_statement", "catch_clause"):
            return False
        if parent.type == "if_statement":
            statement = parent
            break
    if statement is None:
        return False
    condition = m.text(statement.child_by_field_name("condition")).strip()
    while condition.startswith("(") and condition.endswith(")"):
        condition = condition[1:-1].strip()
    atoms = [a.strip() for a in re.split(r"\|\||&&", condition)]
    for atom in atoms:
        while atom.startswith("(") and atom.endswith(")"):
            atom = atom[1:-1].strip()
        match = _SHAPE_ATOM.fullmatch(atom)
        if not match or not any(v in params for v in match.groupdict().values() if v):
            return False
    body = m.body(fn)
    first_decrypt = next((c for c in sj.walk(body) if c.type == "call_expression" and re.search(
        r"decipher|decrypt|createDecipheriv|\.update\(|\.final\(|open|unseal", m.callee_text(c), re.I)), None) if body else None
    return first_decrypt is None or first_decrypt.start_byte > statement.start_byte


def _options_pin_tag(m: sj.Module, options: Node) -> bool:
    options = sj.strip(options)
    if options is None or options.type != "identifier":
        return False
    binding = m.resolve(options)
    return bool(binding is not None and binding.kind == "decl" and binding.node is not None
                and "authTagLength" in m.text(binding.node))


def _numeric_constant(m: sj.Module, node: Node | None) -> bool:
    node = sj.strip(node)
    if node is None:
        return False
    if node.type == "number":
        return True
    if node.type == "identifier":
        binding = m.resolve(node)
        value = sj.strip(binding.node) if binding is not None and binding.kind == "decl" and binding.node is not None else None
        return value is not None and value.type == "number"
    return False


def _tag_length_checked(m: sj.Module, decipher_call: Node) -> bool:
    """The value passed to setAuthTag has its `.length` compared to a fixed number in the same function."""
    fn = m.enclosing_function(decipher_call)
    scope = fn if fn is not None else m.root
    tags = set()
    for node in sj.walk(scope):
        if node.type == "call_expression" and m.callee_name(node) == "setAuthTag":
            tag_args = m.args(node)
            if tag_args and sj.strip(tag_args[0]).type == "identifier":
                tags.add(m.text(sj.strip(tag_args[0])))
    if not tags:
        return False
    for node in sj.walk(scope):
        if node.type != "binary_expression" or m.text(node.child_by_field_name("operator")) not in ("!==", "!=", "===", "==", "<", ">"):
            continue
        sides = [sj.strip(node.child_by_field_name("left")), sj.strip(node.child_by_field_name("right"))]
        for side, other in (sides, sides[::-1]):
            if (side is not None and side.type == "member_expression"
                    and m.text(side.child_by_field_name("property")) == "length"
                    and m.text(side.child_by_field_name("object")) in tags and _numeric_constant(m, other)):
                return True
    return False


def _in_guard_or_catch(node: Node, fn: Node) -> bool:
    for parent in _ancestors(node):
        if parent == fn:
            return False
        if parent.type in ("catch_clause", "if_statement"):
            return True
    return False


_SECRET_ENV = re.compile(r"(SECRET|KEY|TOKEN|PASSWORD|PASSWD|PASS|SALT|PEPPER|SIGNING|PRIVATE|CREDENTIAL|AUTH)", re.I)
# Salts, key/derivation parameters and public identifiers are not secrets even when their names contain KEY/SALT.
_NON_SECRET_ENV = re.compile(r"(SALT|LENGTH|LEN|SIZE|BITS|BYTES|ITERATIONS?|ROUNDS|COST|ALGORITHM|ALGO|ALG|ENCODING|DIGEST|"
                             r"CIPHER|MODE|FORMAT|VERSION|TTL|EXPIRY|EXPIRES\w*|TIMEOUT)$|(^|_)PUBLIC(_|$)|PUBLISHABLE|"
                             r"SITE_?KEY|^(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_", re.I)
_NON_SECRET_VALUE = re.compile(r"\d+|aes-\d+(-\w+)?|sha-?\d+|md5|hmac-?sha-?\d+|(hs|rs|es|ps)\d{3}|chacha20(-poly1305)?|"
                               r"base64(url)?|hex|utf-?8|latin1|binary|ascii|pk_(test|live)_\w+", re.I)


def _env_name(m: sj.Module, node: Node | None) -> str | None:
    node = sj.strip(node)
    if node is None or node.type not in ("member_expression", "subscript_expression"):
        return None
    obj = m.text(node.child_by_field_name("object"))
    if not re.search(r"(process\.env|import\.meta\.env|\benv|Deno\.env|config)$", obj):
        return None
    if node.type == "member_expression":
        return m.text(node.child_by_field_name("property"))
    return sj.string_value(m, node.child_by_field_name("index"))


def _bound_name(m: sj.Module, node: Node) -> str:
    """Name of the variable or property that receives the fallback expression."""
    for parent in _ancestors(node):
        if parent.type == "variable_declarator":
            return m.text(parent.child_by_field_name("name"))
        if parent.type == "pair":
            return _pair_key(m, parent)
        if parent.type == "assignment_expression":
            return m.text(parent.child_by_field_name("left")).split(".")[-1]
        if parent.type not in ("parenthesized_expression", "binary_expression", "as_expression", "non_null_expression",
                               "call_expression", "arguments", "member_expression"):
            break
    return ""


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).upper()


@js
def fallback_secret(ctx: Ctx, m: sj.Module) -> None:
    if m.dev_path() or _tooling_path(m) or re.search(r"(^|/)(verify|seed|check|smoke)[\w.-]*\.[cm]?[jt]s$", m.name, re.I):
        return
    for node in m.nodes("binary_expression"):
        op = m.text(node.child_by_field_name("operator"))
        if op not in ("||", "??"):
            continue
        env = _env_name(m, node.child_by_field_name("left"))
        if env is None or not _SECRET_ENV.search(env) or re.search(r"(URL|HOST|PORT|NAME|ID|REGION|PATH)$", env, re.I):
            continue
        bound = _snake(_bound_name(m, node))
        if _NON_SECRET_ENV.search(env) or (bound and _NON_SECRET_ENV.search(bound)):
            continue
        right = sj.strip(node.child_by_field_name("right"))
        value = sj.string_value(m, right)
        if value is None or len(value) < 4 or _dev_gated(m, node):
            continue
        if _NON_SECRET_VALUE.fullmatch(value):
            continue
        ctx.hit("leas-hardcoded-fallback-secret", m, node, f"env:{env}", "secret-fallback-literal", frozenset({f"env:{env}"}))


# ---- A12 role hierarchy ------------------------------------------------------------------------

_ROLE_RANK = [
    (r"super_?admin|root|owner|sysadmin|platform_?admin", 100),
    (r"admin|administrator", 80),
    (r"manager|moderator|editor|support|staff|operator|maintainer", 60),
    (r"vendor|seller|merchant|member|author|contributor|agent|partner|developer", 40),
    (r"user|customer|buyer|client|subscriber|reporter", 20),
    (r"viewer|guest|anonymous|anon|public|reader|visitor", 10),
]


def _rank(name: str) -> int | None:
    name = name.strip("'\"` ").lower()
    for pattern, value in _ROLE_RANK:
        if re.fullmatch(pattern, name):
            return value
    return None


def _object_roles(m: sj.Module, obj: Node) -> list[tuple[Node, str, Node]]:
    result = []
    for child in obj.named_children:
        if child.type == "pair":
            key = _pair_key(m, child)
            if _rank(key) is not None:
                result.append((child, key, child.child_by_field_name("value")))
    return result


def _table_direction(m: sj.Module, obj: Node) -> tuple[int, list[Node]]:
    """+1 ascending numbers with rank, -1 descending, 0 mixed; discordant keys."""
    entries = [(pair, _rank(key), sj.strip(value)) for pair, key, value in _object_roles(m, obj)]
    entries = [(p, r, float(m.text(v))) for p, r, v in entries if v is not None and v.type == "number"]
    if len(entries) < 3:
        return 0, []
    up = down = 0
    votes: dict[int, int] = {}
    for i, (pa, ra, va) in enumerate(entries):
        for pb, rb, vb in entries[i + 1:]:
            if ra == rb or va == vb:
                continue
            sign = 1 if (ra - rb) * (va - vb) > 0 else -1
            if sign > 0:
                up += 1
            else:
                down += 1
            for node in (pa, pb):
                votes[node.start_byte] = votes.get(node.start_byte, 0) + sign
    if up and down:
        majority = 1 if up >= down else -1
        bad = [p for p, _, _ in entries if votes.get(p.start_byte, 0) * majority < 0]
        return 0, bad
    return (1 if up else -1), []


def _array_direction(m: sj.Module, arr: Node) -> int:
    ranks = [_rank(sj.literal_string(m, c) or "") for c in arr.named_children]
    ranks = [r for r in ranks if r is not None]
    if len(ranks) < 3:
        return 0
    if all(a >= b for a, b in zip(ranks, ranks[1:])):
        return -1
    if all(a <= b for a, b in zip(ranks, ranks[1:])):
        return 1
    return 0


_REQUIRED_SIDE = re.compile(r"(required|minimum|\bmin\w*|need\w*|target|expected|wanted|threshold|level\b)", re.I)


_RECORD_ID = ("id", "name", "role", "key", "slug", "roleId", "roleName")
_RECORD_PARENTS = re.compile(r"parents?|parentRoles?|inherits?|inheritsFrom|inherited|extends|includes|"
                             r"includesRoles|inheritedRoles", re.I)
_RECORD_PERMS = re.compile(r"permissions?|perms|grants?|can|allow(ed)?|actions|scopes|abilities", re.I)
_WILDCARD = ("*", "*:*", "*.*", "all")


def _strings_of(m: sj.Module, value: Node | None) -> list[Node]:
    value = sj.strip(value)
    if value is None:
        return []
    if value.type == "array":
        return [c for c in value.named_children if c.type in ("string", "template_string")]
    if value.type in ("string", "template_string"):
        return [value]
    return []


def _role_records(m: sj.Module) -> list[tuple[str, Node, list[Node], list[str]]]:
    """(role, record, parent-name nodes, permissions) for record-shaped role definitions."""
    records = []
    for obj in m.nodes("object"):
        own: str | None = None
        from_id = False
        container = obj.parent
        while container is not None and container.type in ("parenthesized_expression", "as_expression", "satisfies_expression"):
            container = container.parent
        if container is not None and container.type == "pair":
            own = _pair_key(m, container)
        elif (container is not None and container.type == "array" and len(container.named_children) == 2
              and container.named_children[1] == obj):
            own = sj.literal_string(m, container.named_children[0])
        parents: list[Node] = []
        perms: list[str] = []
        has_parents = False
        for child in obj.named_children:
            if child.type != "pair":
                continue
            key = _pair_key(m, child)
            if key in _RECORD_ID and sj.literal_string(m, child.child_by_field_name("value")):
                own = sj.literal_string(m, child.child_by_field_name("value"))
                from_id = True
            elif _RECORD_PARENTS.fullmatch(key):
                parents = _strings_of(m, child.child_by_field_name("value"))
                has_parents = True
            elif _RECORD_PERMS.fullmatch(key):
                perms = [sj.literal_string(m, s) or "" for s in _strings_of(m, child.child_by_field_name("value"))]
        if own and (has_parents or from_id and perms):
            records.append((own, obj, parents, perms))
    return records


def _record_hierarchy(ctx: Ctx, m: sj.Module) -> None:
    records = _role_records(m)
    wildcard = {own.lower() for own, _, _, perms in records if any(p.strip().lower() in _WILDCARD for p in perms)}
    for own, _obj, parents, _perms in records:
        own_rank = _rank(own)
        for item in parents:
            parent = sj.literal_string(m, item) or ""
            other = _rank(parent)
            inverted = other is not None and own_rank is not None and other > own_rank
            non_admin = own_rank is not None and own_rank < 80 or own_rank is None and not re.search(
                r"admin|super|root|owner", own, re.I)
            if inverted or (non_admin and parent.lower() in wildcard and parent.lower() != own.lower()):
                ctx.hit("leas-inverted-role-hierarchy", m, item, f"literal:role:{own}", f"inherits:{parent}")


@js
def role_hierarchy(ctx: Ctx, m: sj.Module) -> None:
    _record_hierarchy(ctx, m)
    tables: dict[str, int] = {}
    for obj in m.nodes("object"):
        roles = _object_roles(m, obj)
        if len(roles) < 3:
            continue
        direction, bad = _table_direction(m, obj)
        holder = obj.parent
        holder_name = m.text(holder.child_by_field_name("name")) if holder is not None and holder.type == "variable_declarator" else ""
        if holder_name and direction:
            tables[holder_name] = direction
        for pair in bad:
            ctx.hit("leas-inverted-role-hierarchy", m, pair, f"literal:role-rank:{_pair_key(m, pair)}", "role-rank-table")
        for pair, key, value in roles:
            value = sj.strip(value)
            inherited: list[Node] = []
            if value is not None and value.type == "array":
                inherited = [c for c in value.named_children if c.type == "string"]
            elif value is not None and value.type == "string":
                inherited = [value]
            for item in inherited:
                other = _rank(sj.literal_string(m, item) or "")
                own = _rank(key)
                if other is not None and own is not None and other > own:
                    ctx.hit("leas-inverted-role-hierarchy", m, item, f"literal:role:{key}",
                            f"inherits:{sj.literal_string(m, item)}")
    for arr in m.nodes("array"):
        holder = arr.parent
        while holder is not None and holder.type in ("as_expression", "satisfies_expression"):
            holder = holder.parent
        if holder is not None and holder.type == "variable_declarator":
            direction = _array_direction(m, arr)
            if direction:
                tables[m.text(holder.child_by_field_name("name"))] = direction
    if not tables:
        tables_from_imports = _imported_tables(m)
        tables.update(tables_from_imports)
    if not tables:
        return
    rank_fn = _rank_functions(m, tables)
    for node in m.nodes("binary_expression"):
        op = m.text(node.child_by_field_name("operator"))
        if op not in ("<", "<=", ">", ">="):
            continue
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        dl, dr = _rank_expr(m, left, tables, rank_fn), _rank_expr(m, right, tables, rank_fn)
        if not dl or not dr or dl[0] != dr[0]:
            continue
        direction = dl[0]
        left_req, right_req = bool(_REQUIRED_SIDE.search(dl[1])), bool(_REQUIRED_SIDE.search(dr[1]))
        if left_req == right_req:
            # Variable names tie (e.g. both look like "min..."): decide on the ranked role expressions alone.
            left_req, right_req = bool(_REQUIRED_SIDE.search(dl[2])), bool(_REQUIRED_SIDE.search(dr[2]))
        if left_req == right_req:
            continue
        # normalise to "user OP required"
        if left_req:
            op = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}[op]
        user_higher = (op in (">", ">=")) if direction > 0 else (op in ("<", "<="))
        semantics = _branch_semantics(m, node)
        if semantics is None:
            continue
        if (semantics == "allow") != user_higher:
            ctx.hit("leas-inverted-role-hierarchy", m, node, "claims:role", f"rank-compare:{semantics}")


def _imported_tables(m: sj.Module) -> dict[str, int]:
    result: dict[str, int] = {}
    for binding in m.imports().values():
        other = m.project.import_module(m, binding.source)
        if other is None:
            continue
        for obj in other.nodes("object"):
            holder = obj.parent
            if holder is not None and holder.type == "variable_declarator":
                direction, _ = _table_direction(other, obj)
                if direction:
                    result[m.text(holder.child_by_field_name("name")) if False else other.text(holder.child_by_field_name("name"))] = direction
        for fn in other.functions():
            text = other.text(fn)
            for name, direction in list(result.items()):
                if re.search(rf"\b{re.escape(name)}\s*\[", text) and other.function_name(fn):
                    result["fn:" + other.function_name(fn)] = direction
    return result


def _rank_functions(m: sj.Module, tables: dict[str, int]) -> dict[str, int]:
    result = {k[3:]: v for k, v in tables.items() if k.startswith("fn:")}
    for fn in m.functions():
        name = m.function_name(fn)
        if not name:
            continue
        for ret in m.returns(fn):
            for table, direction in tables.items():
                if re.search(rf"\b{re.escape(table)}\s*(\[|\.indexOf\()", m.text(ret)):
                    result[name] = direction
    return result


def _rank_expr(m: sj.Module, node: Node | None, tables: dict[str, int], rank_fn: dict[str, int]) -> tuple[int, str, str] | None:
    node = sj.strip(node)
    if node is None:
        return None
    text = m.text(node)
    for table, direction in tables.items():
        match = re.fullmatch(rf"{re.escape(table)}\s*(\[(.+)\]|\.indexOf\((.+)\))", text, re.S)
        if match:
            role = match.group(2) or match.group(3) or ""
            return direction, role, role
    if node.type == "call_expression":
        name = m.callee_name(node)
        if name in rank_fn:
            role = " ".join(m.text(a) for a in m.args(node))
            return rank_fn[name], role, role
    if node.type == "identifier":
        binding = m.resolve(node)
        if binding is not None and binding.kind == "decl" and binding.node is not None:
            inner = _rank_expr(m, binding.node, tables, rank_fn)
            if inner:
                return inner[0], text + " " + inner[1], inner[2]
    return None


def _branch_semantics(m: sj.Module, node: Node) -> str | None:
    current = node
    while current.parent is not None and current.parent.type in ("parenthesized_expression", "binary_expression", "unary_expression"):
        if current.parent.type == "unary_expression":
            return None
        current = current.parent
    parent = current.parent
    if parent is None:
        return None
    if parent.type == "return_statement" or (parent.type in sj.FUNCTIONS):
        return "allow"
    if parent.type in ("if_statement",) or (parent.type == "parenthesized_expression" and parent.parent is not None
                                             and parent.parent.type == "if_statement"):
        statement = parent if parent.type == "if_statement" else parent.parent
        consequence = m.text(statement.child_by_field_name("consequence"))
        if re.search(r"throw|40[13]|forbidden|Forbidden|return\s+false|deny|unauthori", consequence):
            return "deny"
        if re.search(r"next\(|return\s+true|allow|grant", consequence):
            return "allow"
    return None


# ---- A15 tenant filter fail-open ----------------------------------------------------------------

_TENANT = re.compile(r"\b\w*(tenant|vendor|org|organization|organisation|company|account|workspace|team|shop|store|merchant|"
                     r"seller|customer|owner)_?(Id|ID|id|Key|Slug|slug)\b")
_FILTER_TARGET = re.compile(r"(where|filter|query|conditions?|criteria|match|selector|and\b|scope|params)", re.I)
_REJECT = re.compile(r"(return|throw|res\.status\(\s*40|NextResponse\.json\([^)]*40|notFound|forbidden|unauthori|\{\s*and:\s*\[\s*\]|false\b)", re.I)


def _tenant_guarded(m: sj.Module, node: Node, name: str) -> bool:
    fn = m.outer_functions(node)
    text = m.text(fn[0]) if fn else m.text(m.root)
    guard = re.compile(rf"if\s*\(\s*!\s*[\w.?]*{re.escape(name)}\b[^)]*\)\s*\{{?\s*(return|throw)|"
                       rf"if\s*\(\s*[\w.?]*{re.escape(name)}\s*(==|===)\s*(null|undefined)[^)]*\)\s*\{{?\s*(return|throw)|"
                       rf"{re.escape(name)}\s*\?\?\s*(throw|\(\s*\(\)\s*=>)|assert\w*\(\s*[\w.?]*{re.escape(name)}|"
                       rf"if\s*\(\s*!\s*[\w.?]*{re.escape(name)}\b[^)]*\)\s*(return|throw)")
    if guard.search(text):
        return True
    return _rejects_missing_tenant(m, node, name) or _never_empty(m, node, name)


_MISSING = r"(!\s*[\w.?]*\b{0}\b(?!\s*\()|[\w.?]*\b{0}\s*===?\s*(null|undefined|''|\"\"))"
_REJECTION = re.compile(r"^\s*\{?\s*(throw\b|return\s*(;|\}|$)|return\s+(null|false|undefined|\[\]|notFound|"
                        r"forbidden|unauthori|redirect|new\s+Response|Response\.|NextResponse\.|res\s*\.\s*status\(\s*4|"
                        r"\w+\.status\(\s*4|json\(\s*\{\s*error)|\w+\.status\(\s*4\d\d\s*\))", re.I)


def _rejects_missing_tenant(m: sj.Module, node: Node, name: str) -> bool:
    """An earlier `if (... && !user.tenantId) return 403/throw` rejects tenant-scoped callers without a tenant id."""
    fns = m.outer_functions(node)
    scope = fns[-1] if fns else m.root
    missing = re.compile(_MISSING.format(re.escape(name)))
    for statement in sj.walk(scope):
        if statement.type != "if_statement" or statement.start_byte >= node.start_byte:
            continue
        if statement.start_byte <= node.start_byte < statement.end_byte:
            continue
        if not missing.search(m.text(statement.child_by_field_name("condition"))):
            continue
        if _REJECTION.search(m.text(statement.child_by_field_name("consequence"))):
            return True
    return False


_EMPTY = ("null", "undefined", "''", '""', "``", "0", "false", "{}", "[]")


def _never_empty(m: sj.Module, node: Node, name: str) -> bool:
    """`const tenantId = user.vendorId || user.id`: the value has a non-empty fallback and is never omitted."""
    binding = m.resolve_name(name, node)
    value = sj.strip(binding.node) if binding is not None and binding.kind == "decl" and binding.node is not None \
        and not binding.path else None
    if value is None or value.type != "binary_expression" or m.text(value.child_by_field_name("operator")) not in ("||", "??"):
        return False
    right = sj.strip(value.child_by_field_name("right"))
    if right is None:
        return False
    if right.type in ("string", "template_string"):
        return m.text(right)[1:-1].strip() != ""
    return m.text(right).strip() not in _EMPTY


_CLAIMS_SINK = re.compile(r"(^|\.)(sign|encode|SignJWT|setClaims|json|send|end|write|render|serialize|setHeader|set|"
                          r"redirect|create\w*Token|issue\w*|encrypt|signIn)$")
_QUERY_SINK = re.compile(r"(find\w*|where|andWhere|filter|query|select|aggregate|count\w*|update\w*|delete\w*|upsert|"
                         r"exec|from|match|search|list\w*|get\w*)$", re.I)
_CLAIMS_NAME = re.compile(r"(payload|claims?|token|jwt|session|response|body|profile|user|me|result|props)$", re.I)


def _claims_context(m: sj.Module, node: Node) -> bool:
    """The optional tenant id is spread into a token/claims payload or a response object, not a query filter."""
    for parent in _ancestors(node):
        if parent.type in sj.FUNCTIONS:
            name = m.function_name(parent)
            return bool(name) and bool(re.search(r"(jwt|token|session|claims|serialize|toJSON|response|present|dto)",
                                                 name, re.I))
        if parent.type == "call_expression":
            callee = m.callee_text(parent)
            if _QUERY_SINK.search(m.callee_name(parent)) or re.search(r"(prisma|db|knex|sql|model|collection|repo)", callee,
                                                                      re.I):
                return False
            if _CLAIMS_SINK.search(callee):
                return True
        if parent.type == "pair" and re.fullmatch(r"(where|filter|query|conditions?|criteria|match|\$match|selector|scope)",
                                                  _pair_key(m, parent), re.I):
            return False
        if parent.type == "variable_declarator":
            bound = m.text(parent.child_by_field_name("name"))
            if re.search(r"(where|filter|query|conditions?|criteria|match|selector|scope)", bound, re.I):
                return False
            return bool(_CLAIMS_NAME.search(bound))
        if parent.type == "return_statement":
            fn = m.enclosing_function(parent)
            return fn is not None and bool(re.search(r"(jwt|token|session|claims|serialize|toJSON|response|present|dto)",
                                                     m.function_name(fn) or "", re.I))
    return False


@js
def tenant_filter(ctx: Ctx, m: sj.Module) -> None:
    for statement in m.nodes("if_statement"):
        condition = m.text(statement.child_by_field_name("condition")).strip("() ")
        match = re.fullmatch(r"([\w.?]*?)(\w+)(\s*(!==?|!=)\s*(null|undefined|''|\"\"))?", condition)
        if not match or not _TENANT.fullmatch(match.group(2)):
            continue
        if statement.child_by_field_name("alternative") is not None:
            alternative = m.text(statement.child_by_field_name("alternative"))
            if _REJECT.search(alternative):
                continue
        consequence = m.text(statement.child_by_field_name("consequence"))
        if not re.search(r"(=|\.push\(|\.where\(|\.andWhere\(|\.eq\(|\.filter\()", consequence) or not _FILTER_TARGET.search(consequence):
            continue
        if re.search(r"^\s*\{?\s*(return|throw)", consequence):
            continue
        if _tenant_guarded(m, statement, match.group(2)):
            continue
        ctx.hit("leas-tenant-filter-fail-open", m, statement, f"param:{match.group(2)}", "query-filter:optional-tenant")
    for node in m.nodes("ternary_expression", "binary_expression"):
        if node.type == "binary_expression" and m.text(node.child_by_field_name("operator")) != "&&":
            continue
        condition = node.child_by_field_name("condition") if node.type == "ternary_expression" else node.child_by_field_name("left")
        cond_text = m.text(condition).strip("() ")
        match = re.fullmatch(r"([\w.?]*?)(\w+)(\s*(!==?|!=)\s*(null|undefined))?", cond_text)
        if not match:
            continue
        scoped = sj.strip(node.child_by_field_name("consequence") if node.type == "ternary_expression"
                          else node.child_by_field_name("right"))
        if not _TENANT.fullmatch(match.group(2)) and not (
                _TENANT_NOUN.fullmatch(match.group(2)) and scoped is not None and scoped.type == "object"
                and any(_pair_key(m, c) == match.group(2) for c in scoped.named_children)):
            continue
        if node.type == "ternary_expression":
            alt = sj.strip(node.child_by_field_name("alternative"))
            alt_text = m.text(alt).strip()
            # `: true` grants unrestricted access in access-control callbacks that return a filter or a boolean.
            fail_open_all = alt_text == "true" and scoped is not None and scoped.type == "object"
            if not (fail_open_all or alt_text in ("{}", "undefined", "null", "[]", "''", '""') or (
                    alt is not None and alt.type == "object" and match.group(2) not in alt_text and "and" not in alt_text)):
                continue
        else:
            if scoped is None or scoped.type != "object":
                continue
        holder = node.parent
        while holder is not None and holder.type == "parenthesized_expression":
            holder = holder.parent
        context = m.text(holder) + " " + m.text(_statement(node))
        if not (holder is not None and holder.type in ("spread_element", "pair", "variable_declarator", "arguments",
                                                       "return_statement", "assignment_expression")):
            continue
        if not re.search(r"(where|filter|query|find|match|select|conditions|scope|\$match|\.\.\.|\bequals\b|\$eq\b|\$in\b)",
                         context, re.I):
            continue
        if _tenant_guarded(m, node, match.group(2)) or _claims_context(m, node):
            continue
        ctx.hit("leas-tenant-filter-fail-open", m, node, f"param:{match.group(2)}", "query-filter:optional-tenant")
    _unscoped_early_return(ctx, m)


_TENANT_NOUN = re.compile(r"tenant|vendor|org|organization|organisation|company|account|workspace|team|shop|store|merchant|seller")


def _unscoped_early_return(ctx: Ctx, m: sj.Module) -> None:
    """`if (!tenantId) return filter;` in a helper that otherwise returns the filter scoped by that tenant."""
    for statement in m.nodes("if_statement"):
        if statement.child_by_field_name("alternative") is not None:
            continue
        condition = m.text(statement.child_by_field_name("condition")).strip("() ")
        match = re.fullmatch(r"!\s*([\w.?]*?)(\w+)|([\w.?]*?)(\w+)\s*(===?)\s*(null|undefined)", condition)
        if not match:
            continue
        name = match.group(2) or match.group(4)
        if not _TENANT.fullmatch(name):
            continue
        returned = re.fullmatch(r"\{?\s*return\s+(\w+)\s*;?\s*\}?", m.text(statement.child_by_field_name("consequence")).strip())
        fn = m.enclosing_function(statement)
        if not returned or fn is None:
            continue
        params = [m.text(m.param_pattern(p)) for p in m.parameters(fn)]
        unscoped = returned.group(1)
        if unscoped not in params or name not in params:
            continue
        for ret in m.returns(fn):
            value = sj.strip(ret)
            if value is None or value.type != "object":
                continue
            keys = [m.text(c) if c.type == "shorthand_property_identifier" else _pair_key(m, c) for c in value.named_children]
            spreads = [m.text(c).lstrip(".") for c in value.named_children if c.type == "spread_element"]
            if name in keys and unscoped in spreads:
                ctx.hit("leas-tenant-filter-fail-open", m, statement, f"param:{name}", "query-filter:optional-tenant")
                break
