"""Configuration hardening, feature-flag, GraphQL, JWT, caching and display-name detectors (A16 A17 V3 V6 V8b V9)."""

from __future__ import annotations

import base64
import binascii
import re

from tree_sitter import Node

from . import semantic_js as sj
from .semantic_js import AUTHN
from .semantic_rules import Ctx, callers_text, fn_text, is_dev_condition, js, scope_text
from .semantic_rules_web import _ancestors, _dev_gated, _env_name, _pair_key, _statement, _strings


# ---- A16 hardcoded credentials -------------------------------------------------------------------

_SECRET_NAME = re.compile(r"(password|passwd|passphrase|secret|api_?key|apikey|access_?key|private_?key|credential|auth_?token)$", re.I)
_PLACEHOLDER = re.compile(r"^(|x+|\*+|changeme|password|secret|your[-_\w]*|<.*>|\$\{.*\}|example\w*|placeholder|test|dummy|redacted|todo|none|null)$", re.I)


def _basic_pair(value: str) -> bool:
    match = re.search(r"\bBasic\s+([A-Za-z0-9+/=]{8,})", value)
    if not match:
        return False
    try:
        decoded = base64.b64decode(match.group(1) + "===", validate=False).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return False
    return ":" in decoded and len(decoded.split(":", 1)[1]) >= 3


def _credential_literal(value: str | None) -> bool:
    if value is None or len(value) < 6 or " " in value.strip() or _PLACEHOLDER.match(value.strip()):
        return False
    return bool(re.search(r"[0-9]|[^A-Za-z]", value)) or (re.search(r"[a-z]", value) and re.search(r"[A-Z]", value))


@js
def hardcoded_credential(ctx: Ctx, m: sj.Module) -> None:
    for node in _strings(m):
        value = sj.literal_string(m, node)
        if value is not None and _basic_pair(value):
            ctx.hit("leas-hardcoded-credential", m, node, "literal:basic-auth", "header:authorization")
    for call in m.calls():
        name = m.callee_text(call)
        if name in ("btoa", "Buffer.from") and m.args(call):
            value = sj.string_value(m, m.args(call)[0])
            if value and re.fullmatch(r"[^:/\s]{2,}:[^:/\s]{3,}", value):
                ctx.hit("leas-hardcoded-credential", m, call, "literal:user-password", "header:authorization")
    for node in m.nodes("binary_expression"):
        op = m.text(node.child_by_field_name("operator"))
        if op not in ("===", "==", "!==", "!="):
            continue
        left, right = sj.strip(node.child_by_field_name("left")), sj.strip(node.child_by_field_name("right"))
        if re.match(r"typeof\b", m.text(left)) or re.match(r"typeof\b", m.text(right)):
            continue
        for side, other in ((left, right), (right, left)):
            side_name = re.split(r"[.\[\]'\"?]+", m.text(side).strip("'\"]"))
            side_name = [p for p in side_name if p]
            if not side_name or not re.search(r"(password|passwd|pass|secret|api_?key|apikey|token|pin)$", side_name[-1], re.I):
                continue
            literal = sj.literal_string(m, other)
            if literal is None and other is not None and other.type == "identifier":
                literal = sj.string_value(m, other)
            if _credential_literal(literal) or (literal and len(literal) >= 4 and re.search(r"pass", side_name[-1], re.I)
                                                and not _PLACEHOLDER.match(literal)):
                ctx.hit("leas-hardcoded-credential", m, node, "literal:credential", f"compare:{side_name[-1]}")
                break
    for node in _basic_header_literal_compares(m):
        ctx.hit("leas-hardcoded-credential", m, node, "literal:credential", "header:authorization")


_BASIC_SEGMENT = re.compile(r"(slice|substring|substr)\(\s*6\s*\)|split\(\s*['\"]\s+['\"]\s*\)(\s*\[\s*1\s*\])?|"
                            r"replace\([^)]*Basic|Basic\s", re.I)


def _is_base64_decode(m: sj.Module, call: Node) -> bool:
    name = m.callee_text(call)
    args = m.args(call)
    if not args:
        return False
    if name in ("atob", "window.atob", "globalThis.atob"):
        return True
    return name == "Buffer.from" and len(args) >= 2 and sj.string_value(m, args[1]) in ("base64", "base64url")


def _decl_chain_text(m: sj.Module, node: Node, depth: int = 0, seen: set | None = None) -> str:
    """Text of node plus the declarations its identifiers resolve to (transitively)."""
    seen = set() if seen is None else seen
    texts = [m.text(node)]
    if depth >= 6:
        return texts[0]
    for ident in sj.walk(node):
        if ident.type != "identifier":
            continue
        binding = m.resolve(ident)
        if binding is None or binding.kind != "decl" or binding.node is None or sj.key(binding.node) in seen:
            continue
        seen.add(sj.key(binding.node))
        declarator = binding.node.parent
        if declarator is not None and declarator.type == "variable_declarator":
            texts.append(m.text(declarator.child_by_field_name("name")) + " = ")
        texts.append(_decl_chain_text(m, binding.node, depth + 1, seen))
    return "\n".join(texts)


def _tainted_names(m: sj.Module, start: Node, scope: Node) -> set[str]:
    """Names bound (directly or through later declarations) to the value produced at `start`."""
    node = start
    while node.parent is not None and (node.parent.type in ("await_expression", "parenthesized_expression", "as_expression",
                                                            "non_null_expression", "call_expression")
                                       or node.parent.type == "member_expression" and node.parent.child_by_field_name("object") == node):
        if node.parent.type == "call_expression" and node.parent.child_by_field_name("function") != node:
            break
        node = node.parent
    names: set[str] = set()
    declarator = node.parent
    if declarator is not None and declarator.type == "variable_declarator" and declarator.child_by_field_name("value") == node:
        pattern = declarator.child_by_field_name("name")
        names |= {m.text(i) for i in sj.walk(pattern) if i.type in ("identifier", "shorthand_property_identifier_pattern")}
    if not names:
        return names
    changed = True
    while changed:
        changed = False
        for decl in sj.walk(scope):
            if decl.type != "variable_declarator" or decl.start_byte < start.start_byte:
                continue
            value = decl.child_by_field_name("value")
            if value is None or not any(i.type == "identifier" and m.text(i) in names for i in sj.walk(value)):
                continue
            for ident in sj.walk(decl.child_by_field_name("name")):
                if ident.type in ("identifier", "shorthand_property_identifier_pattern") and m.text(ident) not in names:
                    names.add(m.text(ident))
                    changed = True
    return names


def _uses_names(m: sj.Module, node: Node | None, names: set[str]) -> bool:
    return node is not None and any(i.type == "identifier" and m.text(i) in names for i in sj.walk(node))


def _basic_header_literal_compares(m: sj.Module) -> list[Node]:
    """Values decoded from an HTTP Basic Authorization header compared to string literals."""
    found: list[Node] = []
    for call in m.calls():
        if not _is_base64_decode(m, call):
            continue
        scope = m.enclosing_function(call) or m.root
        if not re.search(r"authorization|Basic", m.text(scope), re.I):
            continue
        if not _BASIC_SEGMENT.search(_decl_chain_text(m, m.args(call)[0])):
            continue
        names = _tainted_names(m, call, scope)
        if not names:
            continue
        for node in sj.walk(scope):
            if node.type == "binary_expression" and m.text(node.child_by_field_name("operator")) in ("===", "==", "!==", "!="):
                left, right = sj.strip(node.child_by_field_name("left")), sj.strip(node.child_by_field_name("right"))
                for side, other in ((left, right), (right, left)):
                    value = sj.string_value(m, other)
                    if _uses_names(m, side, names) and value and len(value) >= 3 and not _PLACEHOLDER.match(value):
                        found.append(node)
                        break
            elif node.type == "call_expression" and m.callee_name(node) in ("includes", "startsWith", "endsWith"):
                callee = m.callee(node)
                obj = sj.strip(callee.child_by_field_name("object")) if callee is not None and callee.type == "member_expression" else None
                args = m.args(node)
                if obj is None or not args:
                    continue
                arg_value = sj.string_value(m, args[0])
                if _uses_names(m, obj, names) and arg_value and len(arg_value) >= 3:
                    found.append(node)
                elif obj.type == "array" and _uses_names(m, args[0], names) and any(
                        (sj.string_value(m, e) or "").find(":") > 0 for e in obj.named_children):
                    found.append(node)
    return found


# ---- A16 truthy security env flags -------------------------------------------------------------

_SECURITY_FLAG = re.compile(r"(ALLOW|DISABLE|SKIP|BYPASS|INSECURE|UNSAFE|DEBUG|IGNORE|NO_?VERIFY|TRUST_?ALL|DANGEROUS|"
                            r"PERMISSIVE|DEMO|MOCK_?AUTH|FAKE|OPEN_?ACCESS|AUTH_?OFF|NO_?AUTH|DEV_?LOGIN|TEST_?MODE)", re.I)
# Env names with on/off security-switch semantics (not lists, URLs or tuning values).
_SWITCH_NAME = re.compile(r"(^|_)(ENABLE|DISABLE|ALLOW|SKIP|BYPASS|TRUST|DEV|IGNORE)_|UNSAFE|INSECURE|DEBUG|NO_?AUTH|AUTH_?OFF|"
                          r"_MODE$|DANGEROUS|MOCK_?AUTH|FAKE_?AUTH|NO_?VERIFY|DEV_?LOGIN|PERMISSIVE", re.I)
_VALUE_LITERAL = ("string", "template_string", "array", "object", "number", "null", "undefined")
_COMPARE_OPS = ("===", "==", "!==", "!=")


def _up(node: Node) -> tuple[Node, Node | None]:
    parent = node.parent
    while parent is not None and parent.type in ("parenthesized_expression", "non_null_expression", "as_expression"):
        node, parent = parent, parent.parent
    return node, parent


def _truthy_use(m: sj.Module, node: Node) -> bool:
    """The raw value of `node` is used directly as a boolean condition (not parsed, split, compared or used as a value)."""
    value_text = m.text(node)
    node, parent = _up(node)
    if parent is None:
        return False
    if parent.type in ("if_statement", "while_statement"):
        return True
    if parent.type == "ternary_expression" and parent.child_by_field_name("condition") == node:
        # `X ? parse(X) : defaults` is a presence check selecting how the value is used.
        branches = m.text(parent.child_by_field_name("consequence")) + m.text(parent.child_by_field_name("alternative"))
        return value_text not in branches
    if parent.type == "unary_expression" and m.text(parent).startswith("!"):
        return True
    if parent.type == "binary_expression" and m.text(parent.child_by_field_name("operator")) in ("&&", "||"):
        op = m.text(parent.child_by_field_name("operator"))
        other = sj.strip(parent.child_by_field_name("right" if parent.child_by_field_name("left") == node else "left"))
        if op == "||" and other is not None and other.type in _VALUE_LITERAL:
            return False
        top = parent
        while True:
            top_node, top_parent = _up(top)
            if top_parent is not None and top_parent.type == "binary_expression" and m.text(
                    top_parent.child_by_field_name("operator")) in ("&&", "||"):
                top = top_parent
                continue
            break
        if m.text(top).count(value_text) > 1:
            return False
        if top_parent is not None and (top_parent.type in ("member_expression", "subscript_expression")
                                       or top_parent.type == "binary_expression" and m.text(
                                           top_parent.child_by_field_name("operator")) in _COMPARE_OPS + ("??",)):
            return False
        return True
    if parent.type == "arguments" and parent.parent is not None and m.callee_text(parent.parent) == "Boolean":
        return True
    if parent.type == "pair" and re.search(r"(enabled|disabled|allow|skip|bypass|insecure|debug)", _pair_key(m, parent), re.I):
        return True
    return False


def _value_use(m: sj.Module, node: Node) -> bool:
    """Compared to a literal, parsed, split or otherwise used as a value rather than a switch."""
    node, parent = _up(node)
    if parent is None:
        return False
    if parent.type == "binary_expression" and m.text(parent.child_by_field_name("operator")) in _COMPARE_OPS + ("??",):
        return True
    if parent.type in ("member_expression", "subscript_expression") and parent.child_by_field_name("object") == node:
        return True
    if parent.type == "arguments" and parent.parent is not None and not re.match(
            r"^(Boolean|console\.\w+|log|logger\.\w+)$", m.callee_text(parent.parent)):
        return True
    return False


def _env_helper_kind(m: sj.Module, fn: Node) -> str | None:
    """'bool' for helpers coercing process.env[param] to a boolean, 'raw' for helpers returning it unchanged."""
    params = {m.text(m.param_pattern(p)) for p in m.parameters(fn)}
    kind: str | None = None
    body_text = re.sub(r"typeof\s+\w+\s*[!=]==?\s*['\"]\w+['\"]", "", m.text(m.body(fn)))
    strict = re.search(r"[!=]==?|\.includes\(|\.test\(|JSON\.parse|parse(Int|Float)|Number\(|\.split\(|\.match\(", body_text)
    for sub in sj.walk(fn):
        if sub.type != "subscript_expression" or m.enclosing_function(sub) != fn:
            continue
        if not re.search(r"(process\.env|import\.meta\.env)$", m.text(sub.child_by_field_name("object"))):
            continue
        if m.text(sj.strip(sub.child_by_field_name("index"))) not in params or strict:
            continue
        node, parent = _up(sub)
        if parent is not None and (parent.type == "unary_expression" and m.text(parent).startswith("!")
                                   or parent.type == "arguments" and m.callee_text(parent.parent) == "Boolean"
                                   or parent.type == "ternary_expression" and parent.child_by_field_name("condition") == node):
            kind = "bool"
        elif parent is not None and (parent.type == "return_statement" or parent.type == "arrow_function"):
            kind = kind or "raw"
    return kind


def _env_helper_call(m: sj.Module, call: Node) -> tuple[str, str] | None:
    """(env name, helper kind) when `call` passes a security-switch name to a dynamic env-reading helper."""
    args = m.args(call)
    if call.type != "call_expression" or not args or len(args) > 2:
        return None
    env = sj.literal_string(m, args[0])
    if not env or not _SWITCH_NAME.search(env):
        return None
    resolved = m.resolve_function(m.callee(call))
    if resolved is None:
        return None
    kind = _env_helper_kind(*resolved)
    return (env, kind) if kind else None


@js
def truthy_env_flag(ctx: Ctx, m: sj.Module) -> None:
    for call in m.calls():
        found = _env_helper_call(m, call)
        if found is None or _dev_gated(m, call):
            continue
        env, kind = found
        if kind == "bool" and not _value_use(m, call) or kind == "raw" and _truthy_use(m, call):
            ctx.hit("leas-truthy-security-env-flag", m, call, f"env:{env}", "truthy-check", frozenset({f"env:{env}"}))
    for node in m.nodes("member_expression", "subscript_expression"):
        env = _env_name(m, node)
        if env is None or not _SWITCH_NAME.search(env) or not re.search(r"(process\.env|import\.meta\.env)", m.text(node)):
            continue
        uses: list[Node] = [node]
        declarator = node.parent
        while declarator is not None and declarator.type in ("parenthesized_expression", "as_expression"):
            declarator = declarator.parent
        if declarator is not None and declarator.type == "variable_declarator" and declarator.child_by_field_name("value") is not None:
            alias = m.text(declarator.child_by_field_name("name"))
            scope = m.enclosing_function(node) or m.root
            uses = [i for i in sj.walk(scope) if i.type == "identifier" and m.text(i) == alias and i.start_byte > declarator.end_byte]
            if any(_value_use(m, use) for use in uses):
                continue
            pair = declarator.parent
            if pair is not None and pair.parent is not None and pair.parent.type == "export_statement":
                for importer in m.project.importers(m):
                    for ident in importer.nodes("identifier"):
                        if importer.text(ident) == alias and _truthy_use(importer, ident) and not _dev_gated(importer, ident):
                            ctx.hit("leas-truthy-security-env-flag", importer, ident, f"env:{env}", "truthy-check",
                                    frozenset({f"env:{env}"}))
        elif declarator is not None and declarator.type == "pair":
            obj = declarator.parent
            holder = obj.parent if obj is not None else None
            key = _pair_key(m, declarator)
            if holder is not None and holder.type == "variable_declarator":
                table = m.text(holder.child_by_field_name("name"))
                members = [(m, i) for i in m.nodes("member_expression") if m.text(i) == f"{table}.{key}"]
                for importer in m.project.importers(m):
                    members += [(importer, i) for i in importer.nodes("member_expression") if importer.text(i) == f"{table}.{key}"]
                for module, member in members:
                    if _truthy_use(module, member) and not _dev_gated(module, member):
                        ctx.hit("leas-truthy-security-env-flag", module, member, f"env:{env}", "truthy-check",
                                frozenset({f"env:{env}"}))
            continue
        for use in uses:
            if _truthy_use(m, use) and not _dev_gated(m, use):
                ctx.hit("leas-truthy-security-env-flag", m, use, f"env:{env}", "truthy-check", frozenset({f"env:{env}"}))


# ---- A16 debug routes and ignored build errors ---------------------------------------------------

_DEBUG_SEGMENT = re.compile(r"(^|/)(debug|demo|_debug|__debug|playground|sandbox|test-\w+|dev-\w+|_dev|internal-debug|"
                            r"mock-?\w*|diagnostics?|phpinfo|healthz-debug|seed|reset-db|impersonate)(/|\.|$)", re.I)
_PROD_GATE = re.compile(r"NODE_ENV|VERCEL_ENV|APP_ENV|notFound\(|isProd|isDev|__DEV__|import\.meta\.env\.(DEV|PROD)|"
                        r"process\.env\.\w*(ENABLE|ALLOW)\w*\s*===\s*['\"]|"
                        r"process\.env(\.\w+|\[['\"]\w+['\"]\])\s*[!=]==?\s*['\"](true|1|on|yes)['\"]")
# Handler or wrapper enforcing an administrative role.
_ROLE_GATE = re.compile(r"require(Admin|Role|Superuser|Staff)\w*\(|\bisAdmin\w*\(|\bhasRole\(|checkRole\(|withRole\(|adminOnly|"
                        r"\.role\s*[!=]==?\s*['\"]\w+['\"]|\broles?\s*:\s*\[?\s*['\"]\w*(admin|owner|staff)\w*['\"]|"
                        r"\broles?\??\.(includes|has|some)\(\s*['\"]\w*(admin|owner|staff)|authorize\(\s*['\"]\w*admin", re.I)


def _without_helper_gates(m: sj.Module, root: Node) -> str:
    """Text of root with if-statements blanked whose condition is only a truthy env-helper switch."""
    data = bytearray(m.data[root.start_byte:root.end_byte])
    for statement in sj.walk(root):
        if statement.type != "if_statement":
            continue
        condition = statement.child_by_field_name("condition")
        helpers = [c for c in sj.walk(condition) if c.type == "call_expression" and _env_helper_call(m, c)] if condition else []
        if not helpers:
            continue
        rest = m.text(condition)
        for helper in helpers:
            rest = rest.replace(m.text(helper), "")
        if _PROD_GATE.search(rest) or _ROLE_GATE.search(rest):
            continue
        start, end = statement.start_byte - root.start_byte, statement.end_byte - root.start_byte
        data[start:end] = b" " * (end - start)
    return data.decode("utf-8", "replace")


def _route_gated(text: str) -> bool:
    return bool(_PROD_GATE.search(text) or _ROLE_GATE.search(text))


@js
def debug_routes(ctx: Ctx, m: sj.Module) -> None:
    lower = m.name.lower()
    routed = re.search(r"(^|/)(app|pages|routes|src/app|src/pages)/", lower)
    if routed and _DEBUG_SEGMENT.search(lower.split("/", 1)[-1] if not lower.startswith(("app/", "pages/")) else lower):
        if not _route_gated(_without_helper_gates(m, m.root)):
            ctx.hit("leas-ungated-debug-route", m, m.root, f"route:{m.name}", "public-route")
    for call in m.calls():
        callee = m.callee_text(call)
        if not re.fullmatch(r"(app|router|server|api|\w*[Rr]outer)\.(get|post|put|patch|delete|all|use)", callee):
            continue
        args = m.args(call)
        path = sj.string_value(m, args[0]) if args else None
        if not path or not _DEBUG_SEGMENT.search(path.lower()):
            continue
        gated = _dev_gated(m, call) or any(
            parent.type == "if_statement" and _route_gated(_without_helper_gates(m, parent.child_by_field_name("condition")))
            for parent in _ancestors(call))
        handler_text = " ".join(_without_helper_gates(m, a) for a in args[1:])
        if gated or _route_gated(handler_text):
            continue
        ctx.hit("leas-ungated-debug-route", m, call, f"route:{path}", "public-route")
    for pair in m.nodes("pair"):
        key = _pair_key(m, pair)
        if key in ("ignoreBuildErrors", "ignoreDuringBuilds") and m.text(pair.child_by_field_name("value")).strip() == "true":
            ctx.hit("leas-build-errors-ignored", m, pair, "literal:true", f"build-config:{key}", origin="dev")


# ---- A17 feature flags granting write access -------------------------------------------------------

_WRITE_KEY = re.compile(r"^(create|update|delete|remove|write|insert|upsert|import|bulk\w*|destroy|edit)$", re.I)
_WRITE_FN = re.compile(r"^(can|allow|may)(Create|Update|Delete|Write|Edit|Import|Remove|Modify)\w*$|^(create|update|delete|write)Access$")
_FLAG_NAME = re.compile(r"(ALLOW|ENABLE|FLAG|IMPORT|SEED|MIGRAT|BYPASS|SKIP|OPEN|FEATURE)", re.I)


def _flag_ref(ctx: Ctx, m: sj.Module, node: Node, params: dict[str, str] | None = None) -> str | None:
    for child in sj.walk(node):
        if params and child.type == "subscript_expression" and re.search(
                r"(process\.env|import\.meta\.env)$", m.text(child.child_by_field_name("object"))):
            index = m.text(sj.strip(child.child_by_field_name("index")))
            if index in params:
                return f"env:{params[index]}"
        env = _env_name(m, child) if child.type in ("member_expression", "subscript_expression") else None
        if env and _FLAG_NAME.search(env):
            return f"env:{env}"
        if child.type in ("identifier", "member_expression") and _FLAG_NAME.search(m.text(child)) and not re.search(
                r"(role|admin|user|permission)", m.text(child), re.I):
            labels = ctx.prov(m).of(child)
            if any(l.startswith("env:") for l in labels):
                return sj.source_label(labels)
            if any(l.startswith("import:") for l in labels) or child.type == "call_expression":
                resolved = _resolve_flag_text(m, child)
                if resolved:
                    return resolved
        if child.type == "call_expression" and _FLAG_NAME.search(m.callee_name(child)):
            resolved = m.resolve_function(m.callee(child))
            if resolved is not None and re.search(r"process\.env|import\.meta\.env", resolved[0].text(resolved[1])):
                return "env:" + m.callee_name(child)
    return None


def _resolve_flag_text(m: sj.Module, node: Node) -> str | None:
    root = node
    while root.type == "member_expression":
        root = root.child_by_field_name("object")
    if root.type != "identifier":
        return None
    binding = m.resolve(root)
    if binding is None or binding.kind != "import":
        return None
    other = m.project.import_module(m, binding.source)
    if other is not None and re.search(r"process\.env|import\.meta\.env", other.text(other.root)):
        return "env:" + m.text(node)
    return None


def _flag_grants(ctx: Ctx, m: sj.Module, fn_or_expr: Node, params: dict[str, str] | None = None) -> Node | None:
    """Return the node where a flag alone (or OR-ed) grants access."""
    expressions: list[Node] = []
    if fn_or_expr.type in sj.FUNCTIONS:
        expressions = m.returns(fn_or_expr)
        body = m.body(fn_or_expr)
        for statement in sj.walk(body) if body is not None else []:
            if statement.type == "if_statement" and m.enclosing_function(statement) == fn_or_expr:
                consequence = m.text(statement.child_by_field_name("consequence"))
                condition = statement.child_by_field_name("condition")
                cond_text = m.text(condition)
                if re.search(r"^\s*\{?\s*return\s+true|^\s*\{?\s*return\s+next\(\)|^\s*\{?\s*next\(\)", consequence) and "&&" not in cond_text:
                    if _flag_ref(ctx, m, condition, params):
                        return condition
    else:
        expressions = [fn_or_expr]
    for expression in expressions:
        expression = sj.strip(expression)
        if expression is None:
            continue
        text = m.text(expression)
        if expression.type == "ternary_expression":
            # `flag ? true : check()` grants access exactly like `flag || check()`.
            condition = sj.strip(expression.child_by_field_name("condition"))
            consequence = sj.strip(expression.child_by_field_name("consequence"))
            if (condition is not None and consequence is not None and m.text(consequence).strip() == "true"
                    and "&&" not in m.text(condition) and _flag_ref(ctx, m, condition, params)):
                return condition
        elif expression.type == "binary_expression" and m.text(expression.child_by_field_name("operator")) == "||":
            for operand in (expression.child_by_field_name("left"), expression.child_by_field_name("right")):
                if "&&" not in m.text(operand) and _flag_ref(ctx, m, operand, params):
                    return operand
        elif "&&" not in text and "||" not in text and _flag_ref(ctx, m, expression, params) and not re.search(
                r"(role|admin|user|permission)", text, re.I):
            return expression
    return None


def _access_factory(m: sj.Module, call: Node) -> tuple[sj.Module, Node, dict[str, str]] | None:
    """`gate('FLAG')` where gate is a factory returning an access function: (module, inner function, param -> literal)."""
    if call.type != "call_expression":
        return None
    resolved = m.resolve_function(m.callee(call))
    if resolved is None:
        return None
    module, factory = resolved
    inner = [sj.strip(r) for r in module.returns(factory)]
    inner = [i for i in inner if i is not None and i.type in sj.FUNCTIONS]
    if not inner:
        return None
    params: dict[str, str] = {}
    args = m.args(call)
    for index, param in enumerate(module.parameters(factory)):
        value = sj.string_value(m, args[index]) if index < len(args) else None
        if value:
            params[module.text(module.param_pattern(param))] = value
    return module, inner[0], params


@js
def feature_flag_write(ctx: Ctx, m: sj.Module) -> None:
    for pair in m.nodes("pair"):
        if not _WRITE_KEY.match(_pair_key(m, pair)):
            continue
        value = sj.strip(pair.child_by_field_name("value"))
        if value is None:
            continue
        target: Node | None = value
        factory_call = value
        if value.type == "identifier":
            # `const writeAccess = gate('FLAG')` then `create: writeAccess`.
            binding = m.resolve(value)
            if binding is not None and binding.kind == "decl" and binding.node is not None:
                init = binding.node
                if init.type == "variable_declarator":
                    init = init.child_by_field_name("value")
                init = sj.strip(init)
                if init is not None and init.type == "call_expression":
                    factory_call = init
        factory = _access_factory(m, factory_call)
        if factory is not None:
            module, inner, params = factory
            found = _flag_grants(ctx, module, inner, params)
            if found is not None:
                ctx.hit("leas-feature-flag-write-access", m, pair, _flag_ref(ctx, module, found, params) or "env:flag",
                        f"access:{_pair_key(m, pair)}")
            continue
        if value.type == "identifier":
            resolved = m.resolve_function(value)
            if resolved is not None:
                other, fn = resolved
                found = _flag_grants(ctx, other, fn)
                if found is not None:
                    ctx.hit("leas-feature-flag-write-access", m, pair, _flag_ref(ctx, other, found) or "env:flag",
                            f"access:{_pair_key(m, pair)}")
                continue
        if value.type in sj.FUNCTIONS or value.type in ("binary_expression", "member_expression", "identifier", "call_expression"):
            found = _flag_grants(ctx, m, target)
            if found is not None:
                ctx.hit("leas-feature-flag-write-access", m, found, _flag_ref(ctx, m, found) or "env:flag",
                        f"access:{_pair_key(m, pair)}")
    for fn in m.functions():
        name = m.function_name(fn)
        if _WRITE_FN.match(name):
            found = _flag_grants(ctx, m, fn)
            if found is not None:
                ctx.hit("leas-feature-flag-write-access", m, found, _flag_ref(ctx, m, found) or "env:flag", f"access:{name}")
    for call in m.calls():
        callee = m.callee_text(call)
        if not re.fullmatch(r"(app|router|\w*[Rr]outer)\.(post|put|patch|delete)", callee):
            continue
        for arg in m.args(call)[1:]:
            arg = sj.strip(arg)
            if arg is not None and arg.type in sj.FUNCTIONS:
                found = _flag_grants(ctx, m, arg)
                if found is not None:
                    ctx.hit("leas-feature-flag-write-access", m, found, _flag_ref(ctx, m, found) or "env:flag",
                            f"route:{callee}")
            elif arg is not None and arg.type == "identifier":
                resolved = m.resolve_function(arg)
                if resolved is not None:
                    found = _flag_grants(ctx, resolved[0], resolved[1])
                    if found is not None:
                        ctx.hit("leas-feature-flag-write-access", m, arg, _flag_ref(ctx, resolved[0], found) or "env:flag",
                                f"route:{callee}")


# ---- V3 GraphQL limits --------------------------------------------------------------------------------

_GRAPHQL_SERVER = re.compile(r"^(ApolloServer|createYoga|graphqlHTTP|createHandler|mercurius|GraphQLModule\.forRoot|"
                             r"startStandaloneServer|graphqlExpress|createServer)$")
_GRAPHQL_LIMIT = re.compile(r"depth|complexity|cost|alias|maxTokens|maxDirectives|batch|armor|disable|validationRules|"
                            r"queryDepth|rateLimit|persisted", re.I)
# Options that switch an amplification feature ON are not limits, even though their names mention one.
_GRAPHQL_ENABLER = re.compile(r"[\w'\"]*(batch|alias|introspection)[\w'\"]*\s*:\s*true\b", re.I)


def _has_graphql_limit(text: str) -> bool:
    return bool(_GRAPHQL_LIMIT.search(_GRAPHQL_ENABLER.sub(" ", text)))


@js
def graphql_limits(ctx: Ctx, m: sj.Module) -> None:
    module_text = m.text(m.root)
    for call in m.nodes("call_expression", "new_expression"):
        name = m.callee_name(call) if call.type == "call_expression" else m.text(call.child_by_field_name("constructor"))
        if name == "createServer" and "graphql" not in module_text.lower():
            continue
        if name == "register" and call.type == "call_expression":
            args = m.args(call)
            if not args or not re.search(r"mercurius", m.text(args[0])):
                continue
            options = m.text(args[1]) if len(args) > 1 else ""
            if not _has_graphql_limit(options + _imported_text(m, args[1] if len(args) > 1 else None)):
                ctx.hit("leas-graphql-no-query-limits", m, call, "body:graphql-query", "graphql:mercurius")
            continue
        if not _GRAPHQL_SERVER.match(name):
            continue
        options = " ".join(m.text(a) for a in m.args(call))
        extra = " ".join(_imported_text(m, a) for a in m.args(call))
        if _has_graphql_limit(options + " " + extra):
            continue
        if re.search(r"(depthLimit|costAnalysis|createComplexity|armor|maxAliases|validationRules)", module_text):
            continue
        ctx.hit("leas-graphql-no-query-limits", m, call, "body:graphql-query", f"graphql:{name}")
    for call in m.calls():
        if m.callee_name(call) != "buildConfig":
            continue
        binding = m.imports().get("buildConfig")
        if binding is None or "payload" not in binding.source:
            continue
        options = " ".join(m.text(a) for a in m.args(call))
        graph = re.search(r"graphQL\s*:\s*\{([^{}]*(\{[^{}]*\}[^{}]*)*)\}", options)
        if graph and re.search(r"disable\s*:\s*true|maxComplexity|depth|alias|validationRules", graph.group(1)):
            continue
        ctx.hit("leas-graphql-no-query-limits", m, call, "body:graphql-query", "graphql:cms-default-endpoint")


def _imported_text(m: sj.Module, node: Node | None) -> str:
    node = sj.strip(node)
    if node is None:
        return ""
    texts = []
    for child in sj.walk(node):
        if child.type == "identifier":
            binding = m.resolve(child)
            if binding is not None and binding.kind == "decl" and binding.node is not None:
                texts.append(m.text(binding.node))
            elif binding is not None and binding.kind == "import":
                other = m.project.import_module(m, binding.source)
                if other is not None:
                    texts.append(other.text(other.root))
    return " ".join(texts)


# ---- V6 JWT decode without verify -----------------------------------------------------------------

_DECODE = re.compile(r"^(decode|jwtDecode|decodeJwt|jwt_decode|decodeToken|parseJwt|decodeJWT|decodeProtectedHeader)$")
_VERIFY = re.compile(r"\b(verify|jwtVerify|verifyToken|verifyJwt|verifyIdToken|verifySessionCookie|verifyAccessToken)\s*\(")
_VERIFY_NAME = re.compile(r"^(verify|jwtVerify|verifyToken|verifyJwt|verifyJWT|verifyIdToken|verifySessionCookie|verifyAccessToken)$")
# Claims that carry identity or authorization meaning (as opposed to display or timing metadata).
_IDENTITY_CLAIM = re.compile(r"^(sub|id|_id|uid|userId|user_id|user|email|role|roles|permissions?|perms|scopes?|scp|groups?|"
                             r"tenant\w*|org\w*|isAdmin|admin|is_admin|account\w*|principal|customerId|memberId|"
                             r"(?-i:[a-z]\w*Id|[a-z]\w*_id))$", re.I)
_DISPLAY_CALL = re.compile(r"^(console\.\w+|logger?\.\w+|log|debug|info|warn|trace|JSON\.stringify|String|format\w*|print\w*)$")
_PASS_THROUGH = ("await_expression", "as_expression", "parenthesized_expression", "non_null_expression", "satisfies_expression",
                 "type_assertion")


def _jwt_payload_segment(m: sj.Module, call: Node) -> bool:
    """JSON.parse(base64-decode(x)) where x is (transitively) the second dot-separated segment of a token."""
    text = _decl_chain_text(m, call)
    if not re.search(r"(atob|Buffer\.from|base64url?|fromBase64)\W", text, re.I):
        return False
    if re.search(r"split\(\s*['\"]\.['\"]\s*\)\s*\[\s*1\s*\]", text):
        return True
    used = {m.text(i) for i in sj.walk(call) if i.type == "identifier"}
    used |= set(re.findall(r"\b([A-Za-z_$][\w$]*)\s*=\s", text)) | set(re.findall(r"\b([A-Za-z_$][\w$]*)\b", text))
    indexed = set(re.findall(r"\b([A-Za-z_$][\w$]*)\s*\[\s*1\s*\]", text))
    scope = m.enclosing_function(call) or m.root
    for declarator in sj.walk(scope):
        if declarator.type != "variable_declarator" or declarator.start_byte > call.start_byte:
            continue
        value = declarator.child_by_field_name("value")
        name = declarator.child_by_field_name("name")
        if value is None or name is None or not re.search(r"\.split\(\s*['\"]\.['\"]\s*\)", m.text(value)):
            continue
        if name.type == "identifier" and m.text(name) in used and (
                re.search(r"\[\s*1\s*\]\s*$", m.text(value)) or m.text(name) in indexed):
            return True
        if name.type == "array_pattern":
            index = 0
            for child in name.children:
                if child.type == ",":
                    index += 1
                elif child.type == "identifier" and index == 1 and m.text(child) in used:
                    return True
    return False


def _dominates(m: sj.Module, verify: Node, target: Node) -> bool:
    """Every path reaching target passes a completed verify call."""
    if any(sj.key(a) == sj.key(verify) for a in _ancestors(target)):
        return True
    if verify.start_byte > target.start_byte:
        return False
    target_path = {sj.key(a) for a in _ancestors(target)}
    child = verify
    for parent in _ancestors(verify):
        if sj.key(parent) in target_path:
            # verify and target split at this node: only a condition or left operand runs before both branches.
            if parent.type in ("if_statement", "ternary_expression"):
                return parent.child_by_field_name("condition") == child
            if parent.type == "binary_expression":
                return parent.child_by_field_name("left") == child
            return parent.type not in ("try_statement", "switch_statement", "switch_body")
        if parent.type in sj.FUNCTIONS or parent.type in ("catch_clause", "else_clause", "switch_case", "switch_default",
                                                           "for_statement", "for_in_statement", "for_of_statement",
                                                           "while_statement", "do_statement"):
            return False
        if parent.type in ("if_statement", "ternary_expression") and parent.child_by_field_name("condition") != child:
            return False
        if parent.type == "try_statement" and parent.child_by_field_name("body") == child and parent.child_by_field_name("handler"):
            return False
        if parent.type == "binary_expression" and parent.child_by_field_name("right") == child and m.text(
                parent.child_by_field_name("operator")) in ("&&", "||", "??"):
            return False
        child = parent
    return True


def _verified_before(m: sj.Module, call: Node) -> bool:
    fn = m.enclosing_function(call)
    scope = fn if fn is not None else m.root
    return any(c.type == "call_expression" and _VERIFY_NAME.match(m.callee_name(c)) and _dominates(m, c, call)
               for c in sj.walk(scope) if c.start_byte < call.start_byte or any(sj.key(a) == sj.key(c) for a in _ancestors(call)))


def _display_only(m: sj.Module, node: Node) -> bool:
    for parent in _ancestors(node):
        if parent.type in sj.FUNCTIONS or parent.type.endswith("statement") or parent.type in (
                "binary_expression", "ternary_expression", "pair", "variable_declarator"):
            if parent.type in ("binary_expression",) and m.text(parent.child_by_field_name("operator")) in ("??", "+"):
                continue
            return False
        if parent.type == "call_expression" and _DISPLAY_CALL.match(m.callee_text(parent)):
            return True
        if parent.type in ("jsx_expression", "template_substitution"):
            return True
    return False


def _projected_return(node: Node) -> bool:
    """An identity claim copied into the returned object (e.g. `return { userId: String(claims.sub) }`)."""
    child = node
    for parent in _ancestors(node):
        if parent.type == "return_statement" or parent.type == "arrow_function" and parent.child_by_field_name("body") == child:
            return True
        if parent.type not in _PASS_THROUGH and parent.type not in ("pair", "object", "arguments", "call_expression", "array"):
            return False
        child = parent
    return False


def _claims_flow(m: sj.Module, value: Node, depth: int = 0) -> tuple[bool, bool]:
    """(decision, returned): whether the decoded value feeds an identity/authorization use, or is returned wholesale."""
    node = value
    while node.parent is not None and node.parent.type in _PASS_THROUGH:
        node = node.parent
    parent = node.parent
    if parent is None:
        return False, False
    if parent.type == "member_expression" and parent.child_by_field_name("object") == node:
        prop = m.text(parent.child_by_field_name("property"))
        if _IDENTITY_CLAIM.match(prop) and _projected_return(parent):
            return True, False
        return bool(_IDENTITY_CLAIM.match(prop)) and not _display_only(m, parent), False
    if parent.type == "return_statement" or parent.type == "arrow_function" and parent.child_by_field_name("body") == node:
        return False, True
    if parent.type == "arguments":
        return not _DISPLAY_CALL.match(m.callee_text(parent.parent)), False
    if parent.type == "variable_declarator" and parent.child_by_field_name("value") == node:
        pattern = parent.child_by_field_name("name")
        if pattern.type == "identifier":
            return _var_flow(m, m.text(pattern), parent, depth)
        keys = [m.text(c.child_by_field_name("key") if c.type == "pair_pattern" else c) for c in pattern.named_children]
        keys = [k.split("=")[0].strip() for k in keys]
        return any(_IDENTITY_CLAIM.match(k) for k in keys), False
    if parent.type == "assignment_expression" and parent.child_by_field_name("right") == node:
        left = parent.child_by_field_name("left")
        if left is not None and left.type == "identifier":
            return _var_flow(m, m.text(left), parent, depth)
        return True, False
    if parent.type in ("spread_element", "pair"):
        return True, False
    return False, False


def _var_flow(m: sj.Module, var: str, after: Node, depth: int) -> tuple[bool, bool]:
    scope = m.enclosing_function(after) or m.root
    decision = returned = False
    if depth > 4:
        return False, False
    for ident in sj.walk(scope):
        if ident.type != "identifier" or m.text(ident) != var or ident.start_byte < after.end_byte:
            continue
        node, parent = ident, ident.parent
        while parent is not None and parent.type in _PASS_THROUGH:
            node, parent = parent, parent.parent
        if parent is None:
            continue
        if parent.type in ("unary_expression", "if_statement") or parent.type == "binary_expression" and m.text(
                parent.child_by_field_name("operator")) in ("&&", "||") or parent.type == "ternary_expression" and (
                parent.child_by_field_name("condition") == node):
            continue
        d, r = _claims_flow(m, ident, depth + 1)
        decision, returned = decision or d, returned or r
    return decision, returned


def _decision_sites(ctx: Ctx, m: sj.Module, value: Node, depth: int = 0) -> list[tuple[sj.Module, Node]]:
    decision, returned = _claims_flow(m, value)
    sites = [(m, value)] if decision else []
    if returned and depth < 3:
        fn = m.enclosing_function(value)
        for caller_module, call in (m.callers(fn) if fn is not None else []):
            if _verified_before(caller_module, call):
                continue
            if _decision_sites(ctx, caller_module, call, depth + 1):
                sites.append((caller_module, call))
    return sites


@js
def jwt_decode(ctx: Ctx, m: sj.Module) -> None:
    for call in m.calls():
        name = m.callee_name(call)
        text = m.text(call)
        manual = name == "parse" and m.callee_text(call) == "JSON.parse" and _jwt_payload_segment(m, call)
        if not (_DECODE.match(name) and name != "decodeProtectedHeader") and not manual:
            continue
        if name == "decode" and not re.search(r"(jwt|jose|token|Jwt|JWT)", m.callee_text(call) + text, re.I):
            continue
        if re.search(r"complete\s*:\s*true", text) and "payload" not in fn_text(m, call):
            continue
        if _verified_before(m, call):
            continue
        if manual and re.search(r"timingSafeEqual|createHmac|subtle\.verify|\.verify\(", fn_text(m, call)):
            continue
        for module, site in _decision_sites(ctx, m, call):
            ctx.hit("leas-jwt-decode-without-verify", module, site, "claims:unverified", "claims-use",
                    frozenset({"claims:unverified"}))


# ---- V8b public cache on authenticated responses ----------------------------------------------------

_PUBLIC_CACHE = re.compile(r"(^|[,\s])(public|s-maxage=\d+)", re.I)
_AUTH_EVIDENCE = re.compile(AUTHN.pattern + r"|authorization|cookies\(\)|getSession|session|\buser(Id)?\b|token", re.I)
# The handler establishes who the caller is.
_HANDLER_AUTH = re.compile(AUTHN.pattern + r"|getIronSession|payload\.auth\(|jwtVerify\(|verifyToken\(|verifyIdToken\(|"
                           r"\bauth\(\s*\)|locals\.user|ctx\.state\.user|event\.locals\.(user|session)", re.I)
# The response body depends on that identity.
_USER_DEPENDENT = re.compile(r"\b(session|user|currentUser|viewer|me|claims|principal|auth|locals)\??\.(user\??\.)?"
                             r"(id|_id|uid|email|sub|userId|tenantId|accountId|customerId|orgId|memberId)\b|"
                             r"\b(userId|ownerId|customerId|accountId|authorId|memberId|tenantId|email)\s*:\s*[\w.?]*"
                             r"\b(session|user|viewer|claims|principal|auth|me)\b", re.I)
_USER_ROUTE = re.compile(r"(^|/)(account|me|my|users?|profile|dashboard|billing|orders?|admin|settings|session|cart|checkout|"
                         r"inbox|notifications?|messages?)(/|$|:|\()", re.I)
_STATIC_ROUTE = re.compile(r"_next/(static|image)|\(\s*\w+(\|\w+)+\s*\)|\.(js|css|png|jpe?g|svg|webp|gif|ico|woff2?)\b|"
                           r"(^|/)(static|assets?|images?|fonts?|public|og)(/|$)", re.I)
_ERROR_RESPONSE = re.compile(r"status\s*:\s*[45]\d\d|\.status\(\s*[45]\d\d|\{\s*error\s*:|\bnotFound\(|status\s*===?\s*[45]\d\d")


def _cache_sites(m: sj.Module, node: Node, depth: int = 0) -> list[tuple[sj.Module, Node, str]]:
    """(module, site, handler text) for each handler applying the cache header at node (directly or via helpers)."""
    outer = m.outer_functions(node)
    if not outer:
        return []
    top = outer[-1]
    callers = m.callers(top) if depth < 2 and not m.is_handler(top) else []
    if callers:
        sites: list[tuple[sj.Module, Node, str]] = []
        for caller_module, call in callers:
            sites += _cache_sites(caller_module, call, depth + 1)
        return sites
    text = m.text(top)
    if top.parent is not None and top.parent.type == "arguments":
        text = m.text(top.parent.parent)
    return [(m, node, text)]


def _branch_helper_safe(m: sj.Module, node: Node) -> bool:
    """A helper choosing between a private and a public directive at runtime (if/switch branches)."""
    fn = m.enclosing_function(node)
    if fn is None or m.is_handler(fn):
        return False
    if not any(n is not node and _private_text(m, n) for n in sj.walk(fn) if n.type in ("string", "template_string")):
        return False
    return any(a.type in ("if_statement", "switch_case", "ternary_expression") for a in _ancestors(node)
               if a.start_byte >= fn.start_byte) or any(
        s.type == "if_statement" and s.end_byte < node.start_byte for s in sj.walk(fn))


@js
def public_cache(ctx: Ctx, m: sj.Module) -> None:
    for node in _strings(m):
        variants = [m.text(node)[1:-1]] + sj.string_variants(m, node)
        if not any(_PUBLIC_CACHE.search(v) and re.search(r"max-age|s-maxage|immutable|stale", v, re.I) for v in variants):
            continue
        if any("private" in v or "no-store" in v for v in variants):
            continue
        if _personalization_branch_safe(ctx, m, node) or _branch_helper_safe(m, node):
            continue
        if m.dev_path() or re.search(r"next\.config", m.name):
            source = _config_source_path(m, node)
            if source and _USER_ROUTE.search(source) and not _STATIC_ROUTE.search(source):
                ctx.hit("leas-cache-public-authenticated", m, node, f"route:{source}", "header:cache-control", origin="authenticated")
            continue
        own = m.outer_functions(node)
        own_text = m.text(own[-1]) if own else ""
        if not re.search(r"cache-control|cacheControl|setHeader|headers|\.set\(|\.header\(|cache", m.text(_statement(node)) + own_text, re.I):
            continue
        for module, site, handler in _cache_sites(m, node):
            if _ERROR_RESPONSE.search(module.text(_statement(site))):
                continue
            if _HANDLER_AUTH.search(handler) and _USER_DEPENDENT.search(handler):
                ctx.hit("leas-cache-public-authenticated", module, site, "session:user", "header:cache-control",
                        origin="authenticated")


def _private_text(m: sj.Module, node: Node | None) -> bool:
    if node is None:
        return False
    variants = [m.text(node)] + sj.string_variants(m, node)
    return any(re.search(r"private|no-store|no-cache", v, re.I) for v in variants)


def _param_index(m: sj.Module, fn: Node, name: str) -> int | None:
    params = fn.child_by_field_name("parameters")
    for index, param in enumerate(params.named_children if params is not None else []):
        ident = param if param.type == "identifier" else next((c for c in sj.walk(param) if c.type == "identifier"), None)
        if ident is not None and m.text(ident) == name:
            return index
    return None


def _personalization_branch_safe(ctx: Ctx, m: sj.Module, node: Node) -> bool:
    """A public directive chosen by `cond ? private : public` is safe unless an authenticated caller selects it."""
    child, parent = node, node.parent
    while parent is not None and parent.type in ("parenthesized_expression", "template_string", "as_expression"):
        child, parent = parent, parent.parent
    if parent is None or parent.type != "ternary_expression" or parent.child_by_field_name("condition") == child:
        return False
    public_on_true = parent.child_by_field_name("consequence") == child
    other = parent.child_by_field_name("alternative" if public_on_true else "consequence")
    if not _private_text(m, other):
        return False
    condition = sj.strip(parent.child_by_field_name("condition"))
    fn = m.enclosing_function(node)
    index = _param_index(m, fn, m.text(condition)) if fn is not None and condition is not None and condition.type == "identifier" else None
    if index is None:
        # The decision is made at runtime from request state (e.g. `session ? private : public`).
        return True
    for caller_module, call in m.callers(fn):
        args = caller_module.args(call)
        arg = caller_module.text(sj.strip(args[index])).strip() if index < len(args) else "undefined"
        selects_private = arg in (("false", "undefined", "null", "0") if public_on_true else ("true",))
        if selects_private:
            continue
        outer = caller_module.outer_functions(call)
        context = caller_module.text(outer[-1] if outer else caller_module.root)
        if _AUTH_EVIDENCE.search(context):
            return False
    return True


def _config_source_path(m: sj.Module, node: Node) -> str | None:
    for parent in _ancestors(node):
        if parent.type == "object":
            for child in parent.named_children:
                if child.type == "pair" and _pair_key(m, child) == "source":
                    return sj.string_value(m, child.child_by_field_name("value"))
    return None


# ---- V9 display names -----------------------------------------------------------------------------

_NAME_FIELD = re.compile(r"^(display_?name|user_?name|nick_?name|full_?name|first_?name|last_?name|screen_?name|handle|"
                         r"public_?name|profile_?name|author_?name|name|alias)$", re.I)
_CHAR_GUARD = re.compile(r"\\p\{(C|Cc|Cf|Co|Cn|Other|Control|Format|Bidi)\}|\\u20[0-6]|\\u200|\\u202|\\u061c|\\x00|\\x1f|"
                         r"\\x7f|\\u0000|\\u001f|\\u007f|control|bidi|printable", re.I)
_REGEX_LITERAL = re.compile(r"(?:^|(?<=[=(,:!&|?;{}\[]))\s*/((?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|"
                            r"[^/\\\n\[])*)/[a-z]*", re.M)
# Regex atoms that admit control/format characters: wildcard, negated/complement classes and \s.
_ADMITS_CONTROL = re.compile(r"\\[SWDsP]|\\p\{(C|Z)")
_ALLOW_ATOM = re.compile(r"\\[wd]|\\p\{(L|M|N)\w*\}|\\(x|u00)([2-6][0-9a-fA-F]|7[0-9a-eA-E])|[A-Za-z0-9 _'.,\-]|\\[.\-'_]")


def _class_members_allowlist(members: str) -> bool:
    rest = _ALLOW_ATOM.sub("", members)
    return not rest and not _ADMITS_CONTROL.search(members)


def _regex_guard(pattern: str) -> bool:
    """An anchored allowlist (^[...]+$ of letters/digits/simple punctuation) or a rejected complement of one."""
    anchored = pattern.startswith("^") and pattern.endswith("$") and not pattern.endswith("\\$")
    body = pattern[1:-1] if anchored else pattern
    classes = re.findall(r"\[(\^?)((?:\\.|[^\]\\])*)\]", body)
    if not anchored:
        # `/[^\p{L}\p{N} ]/.test(v)` used as a reject test is an allowlist in complement form.
        return bool(classes) and all(neg and _class_members_allowlist(members) for neg, members in classes)
    outside = re.sub(r"\[(?:\\.|[^\]\\])*\]", "", body)
    outside = re.sub(r"\{\d*,?\d*\}|[+*?()|]", "", outside)
    if re.search(r"(?<!\\)\.", outside) or _ADMITS_CONTROL.search(outside) or _ALLOW_ATOM.sub("", outside):
        return False
    return all(not neg and _class_members_allowlist(members) for neg, members in classes)


def _char_guard(text: str) -> bool:
    if _CHAR_GUARD.search(text):
        return True
    return any(_regex_guard(match.group(1)) for match in _REGEX_LITERAL.finditer(text))


_NAME_VALIDATOR = re.compile(r"^(validate|sanitize|clean|normalize|check|assert|is(Valid|Safe|Allowed))\w*"
                             r"(Display|User|Nick|Full|Screen|Profile)?Name$")
_TRANSFORM = re.compile(r"^(sanitize|clean|normalize|format|trim)", re.I)


def _name_validator(m: sj.Module, fn: Node) -> str | None:
    name = m.function_name(fn)
    if _NAME_VALIDATOR.match(name):
        return name
    if fn.type != "method_definition" or not re.match(r"^(validate|sanitize|clean|normalize|check|assert|parse|isValid)$", name):
        return None
    for parent in _ancestors(fn):
        if parent.type in ("class_declaration", "class", "abstract_class_declaration"):
            cls = m.text(parent.child_by_field_name("name")) if parent.child_by_field_name("name") is not None else ""
            if re.search(r"(Name|Nick|Handle|Alias)\w*(Validator|Sanitizer|Checker|Policy|Rule)$", cls):
                return f"{cls}.{name}"
            return None
    return None


_SCHEMA_STRING = re.compile(r"^((z|zod|yup|Joi|joi|v|t)\.string\(|v\.pipe\(v\.string\(\))")
_GENERIC_NAME = re.compile(r"^(name|alias)$", re.I)
_PERSON_CONTEXT = re.compile(r"(user|profile|account|customer|contact|author|member|person|people|signup|sign_up|register|"
                             r"registration|player|employee|patient|student|staff|owner|viewer|me\b)", re.I)
_THING_CONTEXT = re.compile(r"(wish|list|collection|folder|product|item|category|categories|tag|project|team|board|album|"
                            r"playlist|file|document|page|post|channel|group|workspace|shop|store|brand|plan|event|course|"
                            r"bucket|label|template|report|dashboard)", re.I)
_NAME_SCHEMA_VAR = re.compile(r"^(display_?name|nick_?name|user_?name|screen_?name|full_?name|first_?name|last_?name|handle|"
                              r"public_?name|profile_?name)(_?(schema|validator|field|rule|type|input))?$", re.I)


def _schema_string(text: str) -> bool:
    compact = re.sub(r"\s+", "", text)
    return bool(_SCHEMA_STRING.match(compact) or re.match(r"^(z|yup|Joi)\.\w+\(\)\.", compact) and "string" in compact)


def _identity_context(m: sj.Module, node: Node) -> bool:
    """Whether a generic `name` field belongs to a person/account schema rather than a thing (list, product, folder...)."""
    labels: list[str] = []
    for parent in _ancestors(node):
        if parent.type == "variable_declarator":
            labels.append(m.text(parent.child_by_field_name("name")))
        elif parent.type == "pair" and parent != node:
            labels.append(_pair_key(m, parent))
        elif parent.type == "object":
            for child in parent.named_children:
                if child.type == "pair" and _pair_key(m, child) in ("slug", "name", "collection", "table", "modelName"):
                    value = sj.literal_string(m, child.child_by_field_name("value"))
                    if value and child != node and not any(a == child for a in _ancestors(node)):
                        labels.append(value)
        elif parent.type in sj.FUNCTIONS or parent.type in ("class_declaration", "class"):
            name = m.function_name(parent) if parent.type in sj.FUNCTIONS else m.text(parent.child_by_field_name("name"))
            labels.append(name)
        elif parent.type == "call_expression" and m.args(parent):
            first = sj.literal_string(m, m.args(parent)[0])
            if first:
                labels.append(first)
    labels.append(m.name.rsplit("/", 1)[-1])
    for label in labels:
        if not label or label in ("fields", "shape", "properties", "default"):
            continue
        if _THING_CONTEXT.search(label):
            return False
        if _PERSON_CONTEXT.search(label):
            return True
    return False


def _identity_collection(m: sj.Module, node: Node) -> bool:
    """A CMS collection whose slug names user accounts (users, profiles, customers...)."""
    for parent in _ancestors(node):
        if parent.type != "object":
            continue
        for child in parent.named_children:
            if child.type == "pair" and _pair_key(m, child) == "slug":
                slug = sj.literal_string(m, child.child_by_field_name("value")) or ""
                return bool(re.match(r"^(users?|profiles?|accounts?|customers?|authors?|contacts?|people|persons?)$", slug, re.I))
    return False


def _schema_definition(m: sj.Module, node: Node) -> tuple[sj.Module, Node] | None:
    """The declaration value of a schema referenced by name (same file or a relative import)."""
    node = sj.strip(node)
    if node is None or node.type != "identifier":
        return None
    binding = m.resolve(node)
    if binding is None:
        return None
    if binding.kind == "decl" and binding.node is not None and not binding.path:
        return m, sj.strip(binding.node)
    if binding.kind == "import" and binding.imported not in ("*", "default"):
        other = m.project.import_module(m, binding.source)
        found = other._declared_in(other.root, binding.imported, other.root) if other is not None else None
        if found is not None and found.kind == "decl" and found.node is not None and not found.path:
            return other, sj.strip(found.node)
    return None


@js
def display_names(ctx: Ctx, m: sj.Module) -> None:
    for pair in m.nodes("pair"):
        key = _pair_key(m, pair)
        if not _NAME_FIELD.match(key) or _GENERIC_NAME.match(key) and not _identity_context(m, pair):
            continue
        value = sj.strip(pair.child_by_field_name("value"))
        if value is None:
            continue
        module, definition = m, value
        if value.type == "identifier":
            resolved = _schema_definition(m, value)
            if resolved is None:
                continue
            module, definition = resolved
        text = module.text(definition)
        if _schema_string(text):
            if _char_guard(text + "\n" + _validator_text(module, definition)):
                continue
            ctx.hit("leas-display-name-control-chars", m, pair, "body:display-name", f"schema:{key}")
    for declarator in m.nodes("variable_declarator"):
        name = m.text(declarator.child_by_field_name("name"))
        value = sj.strip(declarator.child_by_field_name("value"))
        if value is None or not _NAME_SCHEMA_VAR.match(name) or not _schema_string(m.text(value)):
            continue
        if _char_guard(m.text(value) + "\n" + _validator_text(m, value)):
            continue
        ctx.hit("leas-display-name-control-chars", m, declarator, "body:display-name", f"schema:{name}")
    for obj in m.nodes("object"):
        pairs = {_pair_key(m, c): c for c in obj.named_children if c.type == "pair"}
        name_pair = pairs.get("name")
        type_pair = pairs.get("type")
        if name_pair is None or type_pair is None:
            continue
        field = sj.literal_string(m, name_pair.child_by_field_name("value")) or ""
        if not re.match(r"^(display_?name|user_?name|nick_?name|full_?name|screen_?name|handle|public_?name|profile_?name|"
                        r"author_?name|first_?name|last_?name)$", field, re.I) and not (
                field == "name" and _identity_collection(m, obj)):
            continue
        if sj.literal_string(m, type_pair.child_by_field_name("value")) not in ("text", "string"):
            continue
        validate = pairs.get("validate")
        if validate is not None and _char_guard(m.text(validate) + "\n" + _validator_text(m, validate.child_by_field_name("value"))):
            continue
        ctx.hit("leas-display-name-control-chars", m, obj, "body:display-name", f"field:{field}")
    candidates: list[tuple[Node, str, bool]] = []
    for fn in m.functions():
        name = _name_validator(m, fn)
        if name is None:
            continue
        body = m.text(fn)
        if "return" not in body:
            continue
        candidates.append((fn, name, _char_guard(body + "\n" + _validator_text(m, fn))))
    guarded_validator = any(guarded and not _TRANSFORM.match(name.split(".")[-1]) for _, name, guarded in candidates)
    for fn, name, guarded in candidates:
        # A formatting helper next to a guarded validator for the same value is not the validation step.
        if guarded or (guarded_validator and _TRANSFORM.match(name.split(".")[-1])):
            continue
        ctx.hit("leas-display-name-control-chars", m, fn, "param:name", f"validator:{name}")


def _validator_text(m: sj.Module, node: Node | None) -> str:
    texts = []
    for child in sj.walk(node) if node is not None else []:
        if child.type == "identifier":
            binding = m.resolve(child)
            if binding is not None and binding.kind == "decl" and binding.node is not None:
                texts.append(m.text(binding.node))
            elif binding is not None and binding.kind == "import":
                other = m.project.import_module(m, binding.source)
                if other is not None:
                    texts.append(other.text(other.root))
            elif binding is not None and binding.kind == "func" and binding.node is not None:
                texts.append(m.text(binding.node))
    return " ".join(texts)
