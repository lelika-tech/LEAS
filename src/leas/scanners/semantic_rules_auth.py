"""Identity, session, token, client-IP, rate-limit and route-authorization detectors (A1 A4 A5 A6 A7 A11 A14)."""

from __future__ import annotations

import re

from tree_sitter import Node

from . import semantic_js as sj
from .semantic_rules import Ctx, callers_text, is_dev_condition, js, scope_text


def callee_texts(ctx: Ctx, m: sj.Module, root: Node, depth: int = 2) -> str:
    """Text of helper functions called from root, followed through local imports (bounded)."""
    parts: list[str] = []
    frontier = [(m, root)]
    seen: set[tuple[str, int]] = set()
    for _ in range(depth):
        nxt = []
        for module, node in frontier:
            for call in module.calls():
                if not (node.start_byte <= call.start_byte < node.end_byte) or call.type != "call_expression":
                    continue
                resolved = module.resolve_function(module.callee(call))
                if resolved is None:
                    continue
                target_module, target = resolved
                ident = (target_module.name, target.start_byte)
                if ident in seen or (target_module is module and node.start_byte <= target.start_byte < node.end_byte):
                    continue
                seen.add(ident)
                parts.append(target_module.text(target))
                nxt.append((target_module, target))
        frontier = nxt
    return "\n".join(parts)


def declaration_text(m: sj.Module, fn: Node) -> str:
    """Text of the statement that declares a function, including wrappers such as withAuth(...)."""
    current = fn
    while current.parent is not None and current.parent.type not in ("program", "statement_block", "class_body"):
        current = current.parent
    return m.text(current)


# ---- A1 identity linking ------------------------------------------------------------

_IDP_CONTEXT = re.compile(
    r"verifyIdToken|verifySessionCookie|id_?token|idToken|oidc|openid|userinfo|userInfo|profile\.emails|"
    r"passport|OAuth|oauth|federat|social|provider|claims|decodedToken|firebase|GoogleStrategy|jwtVerify|getProfile",
)
_EMAIL_LOOKUP_CALL = re.compile(
    r"(find|get|link|merge|upsert|lookup|load|fetch|attach|connect|associate|bind)\w*", re.I)
_STRONG_VERIFIED = re.compile(
    r"email_?[vV]erified\s*!==?\s*true|email_?[vV]erified\s*===?\s*true|"
    r"if\s*\(\s*!\s*[\w.?\[\]'\"]*email_?[vV]erified\s*\)\s*\{?\s*(return|throw|res\.|next\()|"
    r"!\s*[\w.?\[\]'\"]*email_?[vV]erified\s*\)\s*\{?\s*(return|throw)|"
    r"email_?[vV]erified\s*!==?\s*true\s*\)|\|\|\s*!\s*[\w.?]*email_?[vV]erified\s*\)\s*\{?\s*(return|throw)",
)


def _email_lookup(m: sj.Module, call: Node) -> bool:
    name = m.callee_name(call)
    if not _EMAIL_LOOKUP_CALL.match(name):
        return False
    if re.search(r"ByEmail|Email$", name) and not re.search(r"send|verify|validate", name, re.I):
        return True
    args_text = " ".join(m.text(a) for a in m.args(call))
    return bool(re.search(r"\bemail\b\s*[:,}]|\{\s*email\b|\bemail\s*\}|\.email\b", args_text)) and bool(
        re.search(r"(user|account|member|customer|profile|identit|principal|link|merge|attach|associate)", m.callee_text(call), re.I))


_IDP_SOURCE = re.compile(
    r"verifyIdToken|verifySessionCookie|jwtVerify|getPayload|decode\w*Id\w*Token|id_?[tT]oken|userinfo|userInfo|\bprofile\b|"
    r"\bclaims\b|\w+Claims\b|\bidp\b|oidc|openid|[oO][aA]uth|federat|\baccount\b|decodedToken")
_EMAIL_NAME = re.compile(r"^(email|emails|emailAddress|email_address|mail|primaryEmail)$", re.I)


def _email_exprs(m: sj.Module, call: Node) -> list[Node]:
    found: list[Node] = []
    stack = list(m.args(call))
    while stack:
        node = stack.pop()
        if node.type == "shorthand_property_identifier" and _EMAIL_NAME.match(m.text(node)):
            found.append(node)
        elif node.type == "pair" and _EMAIL_NAME.match(m.text(node.child_by_field_name("key")).strip("'\"")):
            found.append(node.child_by_field_name("value"))
            continue
        elif node.type == "member_expression" and _EMAIL_NAME.match(m.text(node.child_by_field_name("property"))):
            found.append(node)
            continue
        elif node.type == "identifier" and _EMAIL_NAME.match(m.text(node)) and node.parent is not None and node.parent.type == "arguments":
            found.append(node)
        stack.extend(node.named_children)
    return found


def _federated_email(m: sj.Module, node: Node | None, depth: int = 0) -> bool:
    """The email value traces back (through declarations and caller arguments) to federated identity data."""
    if node is None or depth > 5:
        return False
    if _IDP_SOURCE.search(m.text(node)):
        return True
    idents = [node] if node.type in ("identifier", "shorthand_property_identifier") else []
    stack = list(node.named_children)
    while stack:
        child = stack.pop()
        if child.type == "identifier":
            idents.append(child)
        elif child.type != "property_identifier":
            stack.extend(child.named_children)
    for ident in idents[:4]:
        binding = m.resolve_name(m.text(ident), ident)
        if binding is None:
            continue
        if binding.kind == "decl" and binding.node is not None:
            if _federated_email(m, binding.node, depth + 1):
                return True
        elif binding.kind == "param":
            if _IDP_SOURCE.search(m.text(binding.node)):
                return True
            prop = binding.path[0] if binding.path else None
            for cm, caller in m.callers(binding.function):
                value = _caller_value(cm, caller, binding.index, prop)
                if value is not None and _federated_email(cm, value, depth + 1):
                    return True
    return False


@js
def identity_linking(ctx: Ctx, m: sj.Module) -> None:
    for call in m.calls():
        name = m.callee_name(call)
        if name in ("verifyIdToken", "verifySessionCookie"):
            args = m.args(call)
            if args and sj.strip(args[0]).type != "object" and (len(args) < 2 or m.text(args[1]).strip() != "true"):
                if not re.search(r"OAuth2Client|client\.verifyIdToken", m.text(m.root)[:0] + m.callee_text(call)):
                    ctx.hit("leas-idtoken-revocation-unchecked", m, call, "claims:idp", f"call:{name}")
        if call.type != "call_expression" or not _email_lookup(m, call):
            continue
        fn_scope = scope_text(m, call)
        context_text = fn_scope + "\n" + callers_text(ctx, m, call)
        if not _IDP_CONTEXT.search(context_text):
            continue
        if not any(_federated_email(m, expr) for expr in _email_exprs(m, call)):
            continue
        if _STRONG_VERIFIED.search(context_text):
            continue
        ctx.hit("leas-identity-link-unverified-email", m, call, "claims:idp-email", f"call:{m.callee_text(call)}")


# ---- A4 security state in unsigned cookie ----------------------------------------------

_SECURITY_COOKIE = re.compile(
    r"otp|code|attempt|tries|retry|expir|\bexp\b|step.?up|mfa|2fa|two.?factor|totp|challenge|verified|pending|"
    r"lock|fail|nonce|passcode|pin\b|verif", re.I)
_COOKIE_TRUST = re.compile(
    r"verify|unsign|hmac|Hmac|decrypt|jwtVerify|timingSafeEqual|signedCookies|getIronSession|unseal|openSealed|"
    r"checkSignature|validateSignature", )
_STORE_LOOKUP = re.compile(r"redis|\.get\w*\(|findUnique|findFirst|findOne|findById|sessionStore|store\.|kv\.|cache\.", re.I)
_PARSE_USE = re.compile(r"JSON\.parse|atob|Buffer\.from|base64|===?\s*['\"](true|1|yes)['\"]|Number\(|parseInt|Date\.now|new Date|"
                        r"[<>]=?|\.(code|exp|expires\w*|attempts?|userId|verified|challenge|otp)\b")


def _cookie_reads(ctx: Ctx, m: sj.Module):
    prov = ctx.prov(m)
    for node in m.nodes("call_expression", "member_expression", "subscript_expression"):
        if node.type == "call_expression" and m.callee_name(node) not in ("get", "getAll"):
            continue
        if node.parent is not None and node.parent.type == "call_expression" and node.parent.child_by_field_name("function") == node:
            continue
        labels = prov._source(node) if node.type == "call_expression" else None
        if labels is None and node.type != "call_expression":
            obj = node.child_by_field_name("object")
            obj_labels = prov.of(obj) if obj is not None else frozenset()
            if "request-cookies" in obj_labels or re.search(r"(^|\.)cookies$", m.text(obj)):
                prop = m.text(node.child_by_field_name("property")) if node.type == "member_expression" else (
                    sj.string_value(m, node.child_by_field_name("index")) or "?")
                if prop in ("get", "set", "delete", "getAll", "has"):
                    continue
                labels = frozenset({f"cookie:{prop.lower()}"})
        if labels:
            for label in labels:
                if label.startswith("cookie:"):
                    yield node, label[7:]


_INTEGRITY_CALL = re.compile(
    r"^(verify|unsign|jwtVerify|verifyJwt|verifyToken|verifySignature|verify\w*Cookie|verifySigned\w*|unseal\w*|decrypt\w*|"
    r"open\w*Seal\w*|checkSignature|validateSignature|verifyHmac|\w*[Uu]nsign\w*|parseSigned\w*|readSigned\w*|getSigned\w*)$")
_INTEGRITY_BODY = re.compile(r"createHmac|\.verify\(|jwtVerify|createDecipheriv|subtle\.(verify|decrypt)|unseal|unsign|hmac", re.I)


_STATE_FIELDS = r"(code|exp|expires\w*|attempts?|userId|user_id|verified|challenge|otp|step|stage|level|mfa\w*|phone|email)"


def _decoded(v: str) -> str:
    """`v` passed to a decoder/parser (the result is then state)."""
    return rf"(JSON\.parse|atob|Buffer\.from|decode\w*|parse\w*|deserializ\w*|fromBase64\w*)\(\s*{v}\b"


def _trusted_as_state(v: str) -> str:
    """`v` itself read as a state field, compared, or used as an expected value."""
    return (rf"\b{v}\s*(\?\.|\.)\s*{_STATE_FIELDS}\b|\b{v}\s*[<>]=?[^=>]|[<>]=?\s*{v}\b|"
            rf"\b{v}\s*===?\s*['\x22](true|1|yes|ok|verified)['\x22]|(expected\w*|challenge\w*)\s*:\s*{v}\b")


def _names(group: str) -> list[str]:
    return [n.strip().split(":")[-1].strip().split("=")[0].strip() for n in group.split(",") if n.strip()]


def _cookie_state_used(m: sj.Module, node: Node, scope: str) -> bool:
    """A cookie value is security state when it is decoded, read for state fields or compared, not when it is only an opaque store key."""
    statement = m.enclosing_statement_text(node)
    cookie_text = m.text(node)
    rest = statement.replace(cookie_text, "COOKIE", 1)
    if re.search(_decoded("COOKIE"), rest) or re.search(_trusted_as_state("COOKIE"), rest) or re.search(
            rf"COOKIE\s*(\?\.value|\.value)?\s*\)\s*(\?\.|\.)\s*{_STATE_FIELDS}", rest):
        return True
    declared = re.match(r"\s*(?:const|let|var)\s+(?:\{([^}]*)\}|(\w+))", rest)
    if not declared:
        return bool(re.search(r"(expected\w*|challenge\w*)\s*:|===|!==|[<>]", rest))
    if declared.group(1) and re.search(r"COOKIE", rest) and re.search(_decoded(r"\w*"), rest):
        return True
    queue = _names(declared.group(1) or declared.group(2))
    if any(re.match(r"expected", n, re.I) or re.search(r"(^c|C)hallenge$", n) for n in queue):
        return True
    lines = [l for l in scope.splitlines() if cookie_text not in l]
    seen: set[str] = set()
    while queue:
        v = queue.pop()
        if v in seen or not re.match(r"^\w+$", v):
            continue
        seen.add(v)
        for line in lines:
            if not re.search(rf"\b{v}\b", line):
                continue
            if re.search(_trusted_as_state(v), line):
                return True
            alias = re.match(r"\s*(?:const|let|var)\s+(?:\{([^}]*)\}|(\w+))\s*=", line)
            if re.search(_decoded(v), line):
                if alias:
                    queue.extend(_names(alias.group(1) or alias.group(2)))
                    if alias.group(1):
                        return True
                    continue
                return True
            if _STORE_LOOKUP.search(line):
                continue
            if alias:
                queue.extend(_names(alias.group(1) or alias.group(2)))
    return False


def _cookie_trusted(ctx: Ctx, m: sj.Module, node: Node, scope_node: Node | None) -> bool:
    scope = m.text(scope_node) if scope_node is not None else m.text(m.root)
    if re.search(r"signedCookies|getIronSession|getSignedCookie|unsealData|sealData", scope):
        return True
    statement = m.enclosing_statement_text(node)
    declared = re.match(r"\s*(?:const|let|var)\s+(\w+)", statement)
    names = {declared.group(1)} if declared else set()
    root = scope_node if scope_node is not None else m.root
    if re.search(r"timingSafeEqual|safeCompare|constantTime\w*", scope):
        bodies = scope
        for call in m.calls():
            if call.type == "call_expression" and root.start_byte <= call.start_byte < root.end_byte:
                resolved = m.resolve_function(m.callee(call))
                if resolved is not None:
                    bodies += resolved[0].text(resolved[1])
        if re.search(r"createHmac|hmac|subtle\.sign", bodies, re.I):
            return True
    for call in m.calls():
        if call.type != "call_expression" or not (root.start_byte <= call.start_byte < root.end_byte):
            continue
        args_text = " ".join(m.text(a) for a in m.args(call))
        direct = node.start_byte >= call.start_byte and node.end_byte <= call.end_byte and call != node
        if not direct and not any(re.search(rf"\b{re.escape(n)}\b", args_text) for n in names):
            continue
        if _INTEGRITY_CALL.match(m.callee_name(call)):
            return True
        resolved = m.resolve_function(m.callee(call))
        if resolved is not None and _INTEGRITY_BODY.search(resolved[0].text(resolved[1])):
            return True
    return False


_DYNAMIC_STATE = r"(code|attempts?|otp|exp|expires\w*|challenge|verified)"


def _cookie_name_fragments(m: sj.Module, node: Node) -> str:
    """Static fragments of a computed cookie name (template literal or concatenation); unknown parts are dropped."""
    if node.type == "call_expression":
        args = m.args(node)
        key_node = args[0] if args else None
    elif node.type == "subscript_expression":
        key_node = node.child_by_field_name("index")
    else:
        key_node = None
    if key_node is None:
        return ""
    return " ".join(v for v in sj.string_variants(m, key_node) if v)


def _dynamic_state_fields(m: sj.Module, node: Node, scope: str) -> set[str]:
    """Distinct state fields read from the decoded value of a cookie (not from a store looked up with it)."""
    statement = m.enclosing_statement_text(node)
    cookie_text = m.text(node)
    rest = statement.replace(cookie_text, "COOKIE", 1)
    fields = set(re.findall(rf"COOKIE\s*(?:\?\.value|\.value)?\s*\)*\s*(?:\?\.|\.)\s*{_DYNAMIC_STATE}\b", rest))
    declared = re.match(r"\s*(?:const|let|var)\s+(?:\{([^}]*)\}|(\w+))", rest)
    if not declared:
        return fields
    if declared.group(1) and re.search(_decoded(r"[\w.]*COOKIE"), rest):
        fields |= {n for n in _names(declared.group(1)) if re.fullmatch(_DYNAMIC_STATE, n)}
    queue = _names(declared.group(1) or declared.group(2))
    lines = [l for l in scope.splitlines() if cookie_text not in l]
    seen: set[str] = set()
    while queue:
        v = queue.pop()
        if v in seen or not re.match(r"^\w+$", v):
            continue
        seen.add(v)
        for line in lines:
            if not re.search(rf"\b{v}\b", line) or _STORE_LOOKUP.search(line):
                continue
            fields |= set(re.findall(rf"\b{v}\s*(?:\?\.|\.)\s*{_DYNAMIC_STATE}\b", line))
            alias = re.match(rf"\s*(?:const|let|var)\s+(?:\{{([^}}]*)\}}|(\w+))\s*(?::[^=]+)?=\s*(.*)$", line)
            if alias and re.search(rf"\b{v}\b", alias.group(3)):
                if alias.group(1):
                    fields |= {n for n in _names(alias.group(1)) if re.fullmatch(_DYNAMIC_STATE, n)}
                queue.extend(_names(alias.group(1) or alias.group(2)))
    return fields


@js
def security_cookie(ctx: Ctx, m: sj.Module) -> None:
    for node, name in _cookie_reads(ctx, m):
        dynamic = name == "?"
        test_name = _cookie_name_fragments(m, node) if dynamic else name
        scope = scope_text(m, node)
        if _SECURITY_COOKIE.search(test_name):
            outer = m.outer_functions(node)
            if _cookie_trusted(ctx, m, node, outer[-1] if outer else None):
                continue
            if not _cookie_state_used(m, node, scope):
                continue
        elif dynamic:
            outer = m.outer_functions(node)
            if _cookie_trusted(ctx, m, node, outer[-1] if outer else None):
                continue
            if len(_dynamic_state_fields(m, node, scope)) < 2:
                continue
        else:
            continue
        label = name if not dynamic else (re.sub(r"\W+", "-", test_name).strip("-") or "?") + "*"
        ctx.hit("leas-security-state-unsigned-cookie", m, node, f"cookie:{label}", "security-decision")


# ---- A5 one-time tokens ---------------------------------------------------------------

_TOKENISH = re.compile(r"token|magic|invite|reset|verification|verify|otp|nonce|passcode|link", re.I)
_LOOKUP = re.compile(r"^(find\w*|get\w*|select\w*|lookup\w*|load\w*|fetch\w*|read\w*|query|one|first|hget|hgetall)$")
_MUTATE = re.compile(r"^(update\w*|delete\w*|destroy|remove\w*|mark\w*|consume\w*|invalidate\w*|revoke\w*|del|unlink|save|use\w*|expire\w*|set)$")
_ATOMIC = re.compile(r"updateMany|deleteMany|findOneAndUpdate|findOneAndDelete|findAndModify|RETURNING|getdel|GETDEL|getDel|"
                     r"FOR UPDATE|\$transaction|transaction\(|\.count\b|rowCount|modifiedCount|deletedCount|affectedRows|"
                     r"changes\b|numUpdated|\bWATCH\b|compareAndSwap|returning\(", )
_LOG_CALL = re.compile(r"^(console|logger|log|logging|this\.logger|this\.log|fastify\.log|req\.log|request\.log)\.(log|info|debug|warn|error|trace)$|^(log|debug|logInfo|logDebug|logWarn)$")
_TOKEN_NAME = re.compile(
    r"^(raw|plain|reset|magic|invite|verification|verify|access|refresh|id|session|csrf|auth|bearer|login|email|one_?time|otp)?_?[tT]oken$|"
    r"^(otp|otpCode|magicLink|resetLink|resetUrl|verificationUrl|verifyUrl|inviteLink|inviteUrl|loginLink|signInLink|verificationLink)$")


_TOOLING_PATH = re.compile(r"(^|/)(scripts?|tools|tooling|bin)/")
_TOKEN_META = re.compile(r"^(length|id|type|kind|tokenType|token_type|expiresAt|expires_at|expires|expiresIn|exp|iat|nbf|iss|issuer|kid|alg|"
                         r"aud|audience|sub|userId|user_id|createdAt|created_at|scope|scopes|status|provider|revoked|usedAt|used_at)$")


def _token_presence_only(m: sj.Module, node: Node) -> bool:
    """The token expression only contributes its presence or metadata (not its value) to the log argument."""
    parent = node.parent
    while parent is not None and parent.type in ("parenthesized_expression", "non_null_expression", "as_expression"):
        node, parent = parent, parent.parent
    if parent is None:
        return False
    if parent.type == "member_expression" and parent.child_by_field_name("object") == node:
        return bool(_TOKEN_META.match(m.text(parent.child_by_field_name("property"))))
    if parent.type == "unary_expression":
        return True
    if parent.type == "ternary_expression" and parent.child_by_field_name("condition") == node:
        return True
    if parent.type == "binary_expression" and m.text(parent.child_by_field_name("operator")) in ("===", "!==", "==", "!=", "instanceof"):
        return True
    if parent.type == "arguments" and parent.parent is not None and parent.parent.type == "call_expression" and \
            m.callee_text(parent.parent) == "Boolean":
        return True
    return False


_TX = re.compile(r"\$transaction|transaction\(|FOR UPDATE|\bWATCH\b|compareAndSwap|RETURNING|returning\(")


def _token_atomic(m: sj.Module, fn: Node, body: str, helper_text: str) -> bool:
    """Atomic consumption evidence tied to the token: a transaction/lock, or an atomic call or line that mentions the token."""
    if _TX.search(body):
        return True
    for call in m.calls():
        if call.type == "call_expression" and fn.start_byte <= call.start_byte < fn.end_byte and _ATOMIC.search(m.text(call)) and _TOKENISH.search(m.text(call)):
            return True
    return any(_ATOMIC.search(line) and _TOKENISH.search(line) for line in helper_text.splitlines())


_ONE_TIME = re.compile(r"magic|reset|invite|invitation|verif|otp|one.?time|login.?(link|token)|sign.?in.?(link|token)|confirm|passcode|nonce|"
                       r"recover|activation|activate|email.?token", re.I)
_NOT_ONE_TIME = re.compile(r"csrf|xsrf|device|push|fcm|apns|expo\w*Token|api.?key|api.?token|apiToken|access.?token|personal.?access|"
                           r"\bpat\b|bearer|oauth|webhook", re.I)
_MARKED_USED = re.compile(r"\b(used|consumed|usedAt|used_at|consumedAt|consumed_at|redeemed\w*|isUsed|is_used)\b")


_NETWORK_READ = re.compile(r"^(fetch|\$fetch|ofetch|ky|got|needle|superagent)$")
_NETWORK_CLIENT = re.compile(r"^(axios|got|ky|superagent|needle|undici|https?|\$?http|ofetch|\$fetch)\b")
_DOM_READ = re.compile(r"\b(getAttribute|querySelector\w*|getElementBy\w*|getElementsBy\w*|closest)\s*\(|\bdocument\.|\.dataset\b|"
                       r"\bwindow\.|\bnavigator\.")
_STORE_READ = re.compile(r"\.(find\w*|select\w*|query(?!Selector)\w*|\$queryRaw\w*|get|hget\w*|mget|lookup\w*)\s*[(`]")
_IDENTITY_HELPER = re.compile(r"[Vv]erify|[Ii]dentity")


def _non_store_lookup(m: sj.Module, call: Node) -> bool:
    """A read that is not a data-store lookup of a stored token: a network fetch, a DOM read, or an identity-verification
    helper returning the authenticated principal."""
    name, callee = m.callee_name(call), m.callee_text(call)
    if _NETWORK_READ.match(name) or _NETWORK_CLIENT.match(callee) or _IDENTITY_HELPER.search(name):
        return True
    if _DOM_READ.search(callee + "("):
        return True
    resolved = m.resolve_function(m.callee(call))
    if resolved is not None:
        helper = resolved[0].text(resolved[1])
        reads_remote = _DOM_READ.search(helper) or re.search(r"(?<![\w.])(fetch|\$fetch|ofetch)\s*\(|\baxios\b", helper)
        if reads_remote and not _STORE_READ.search(helper):
            return True
    return False


def _token_lookups(ctx: Ctx, m: sj.Module, fn: Node) -> list[Node]:
    result = []
    prov = ctx.prov(m)
    for call in m.calls():
        if call.type != "call_expression" or not (fn.start_byte <= call.start_byte < fn.end_byte):
            continue
        name = m.callee_name(call)
        text = m.callee_text(call) + " " + " ".join(m.text(a) for a in m.args(call))
        if re.search(r"cookies|headers|searchParams|params|formData|env|\bform\b|query|body|\breq\b|request", m.callee_text(call)):
            continue
        if not (_LOOKUP.match(name) and _TOKENISH.search(text) and not re.search(r"AndUpdate|AndDelete", name)):
            continue
        if _non_store_lookup(m, call):
            continue
        if _NOT_ONE_TIME.search(text):
            continue
        if not _ONE_TIME.search(text):
            # A generic token only has one-time semantics when a request-supplied value is looked up and then marked used.
            labels = frozenset().union(*(prov.of(a) for a in m.args(call))) if m.args(call) else frozenset()
            supplied = sj.user_controlled(labels) or any(l.startswith("param:") for l in labels)
            if not (supplied and _MARKED_USED.search(m.text(fn)[call.end_byte - fn.start_byte:])):
                continue
        result.append(call)
    return result


_EXPIRY = re.compile(r"expir|expires|\bexp\b|ttl|TTL|validUntil|valid_until|maxAge|createdAt|created_at|issuedAt|\bEX\b|'EX'|\"EX\"|setex|age\b")


def _store_key_ttl(m: sj.Module, lookup: Node) -> bool:
    """A key-value lookup whose key prefix is written elsewhere in the module with a TTL (EX/PX/setex/expire)."""
    args = m.args(lookup)
    if not args:
        return False
    prefixes = {v for v in sj.string_variants(m, args[0]) if len(v) >= 3}
    if not prefixes:
        return False
    for call in m.calls():
        if call.type != "call_expression" or call == lookup:
            continue
        if not re.match(r"^(set|setex|setEx|psetex|pSetEx|hset|hSet|expire|pexpire|expireAt|set\w*)$", m.callee_name(call)):
            continue
        call_args = m.args(call)
        if not call_args or not prefixes & {v for v in sj.string_variants(m, call_args[0]) if v}:
            continue
        if re.search(r"'(EX|PX)'|\"(EX|PX)\"|\b(ex|px|EX|PX|ttl|TTL)\s*:|setex|setEx|expire", m.text(call), re.I):
            return True
    return False


def _expiry_evidence(m: sj.Module, fn: Node, lookup: Node, body: str) -> str:
    """Text that can carry expiry checks for the looked-up token: the lookup and its helper, statements using its result and
    helpers given its result."""
    parts = [m.text(lookup)]
    resolved = m.resolve_function(m.callee(lookup))
    if resolved is not None:
        parts.append(resolved[0].text(resolved[1]))
    if _store_key_ttl(m, lookup):
        parts.append("EX")
    declarator = lookup.parent
    while declarator is not None and declarator.type not in ("variable_declarator", "expression_statement", "statement_block"):
        declarator = declarator.parent
    names: set[str] = set()
    if declarator is not None and declarator.type == "variable_declarator":
        names = set(re.findall(r"\w+", m.text(declarator.child_by_field_name("name"))))
    if not names:
        parts.append(body)
    else:
        parts.extend(n for n in names if _EXPIRY.search(n) and len(re.findall(rf"\b{re.escape(n)}\b", body)) > 1)
        for n in names:
            parts.extend(p for p in re.findall(rf"\b{re.escape(n)}\s*(?:\?\.|\.|\[\s*['\"])\s*(\w+)", body) if _EXPIRY.search(p))
    # Other queries in the function keyed by the same token value (e.g. an atomic consume with an expiry filter).
    keys = {m.text(n) for a in m.args(lookup) for n in sj.walk(a) if n.type in ("identifier", "shorthand_property_identifier")}
    for call in m.calls():
        if call.type == "call_expression" and call != lookup and fn.start_byte <= call.start_byte < fn.end_byte and keys:
            args_text = " ".join(m.text(a) for a in m.args(call))
            if any(re.search(rf"\b{re.escape(k)}\b", args_text) for k in keys):
                parts.append(args_text)
    for call in m.calls():
        if call.type != "call_expression" or not (lookup.end_byte <= call.start_byte < fn.end_byte):
            continue
        args_text = " ".join(m.text(a) for a in m.args(call))
        if not any(re.search(rf"\b{re.escape(n)}\b", args_text) for n in names):
            continue
        target = m.resolve_function(m.callee(call))
        if target is not None:
            parts.append(target[0].text(target[1]))
    return "\n".join(parts)


@js
def one_time_tokens(ctx: Ctx, m: sj.Module) -> None:
    for fn in m.functions():
        if m.enclosing_function(fn) is not None:
            continue
        body = m.text(fn)
        if not _TOKENISH.search(body):
            continue
        lookups = _token_lookups(ctx, m, fn)
        if lookups:
            first = lookups[0]
            helper_text = callee_texts(ctx, m, fn)
            for call in m.calls():
                if call.type != "call_expression" or call.start_byte <= first.end_byte or call.start_byte >= fn.end_byte:
                    continue
                name = m.callee_name(call)
                text = m.callee_text(call) + " " + " ".join(m.text(a) for a in m.args(call))
                if not _MUTATE.match(name) or re.search(r"cookies|headers|res\.|response|Header|password", m.callee_text(call)):
                    continue
                if not (_TOKENISH.search(text) or re.search(r"used|consumed|\bid\b", text)):
                    continue
                if _ATOMIC.search(m.text(call)) or _token_atomic(m, fn, body, helper_text):
                    break
                ctx.hit("leas-one-time-token-lifecycle", m, call, "lookup:" + m.callee_text(first), "separate-consume:" + m.callee_text(call))
                break
            if not _EXPIRY.search(_expiry_evidence(m, fn, first, body)):
                ctx.hit("leas-one-time-token-lifecycle", m, first, "lookup:" + m.callee_text(first), "accepted-without-expiry")
        # Tokens written to storage without expiry.
        if re.search(r"randomBytes|randomUUID|nanoid|generate\w*Token|createToken|getRandomValues|uuid", body) and not re.search(
                r"expir|expires|\bexp\b|ttl|TTL|validUntil|valid_until|\bEX\b|setex|maxAge", body):
            for call in m.calls():
                if not (fn.start_byte <= call.start_byte < fn.end_byte) or call.type != "call_expression":
                    continue
                if re.match(r"^(create|insert\w*|set|hset|save|put|add|store\w*|update\w*|insertOne)$", m.callee_name(call)) and re.search(
                        r"\b\w*[tT]oken\w*\s*[:,}]|\(\s*['\"`][^'\"`]*(token|verify|reset|invite|magic)", " ".join(m.text(a) for a in m.args(call))[:600]):
                    if re.search(r"cookies|headers|res\.|Header", m.callee_text(call)) or _NOT_ONE_TIME.search(m.text(call)[:600]):
                        continue
                    ctx.hit("leas-one-time-token-lifecycle", m, call, "random:secure", "token-stored-without-expiry")
                    break
    if m.dev_path() or _TOOLING_PATH.search(m.name.lower()):
        return
    prov = ctx.prov(m)
    for call in m.calls():
        if call.type != "call_expression" or not _LOG_CALL.match(m.callee_text(call)):
            continue
        for arg in m.args(call):
            leaked = None
            for node in sj.walk(arg):
                if node.type in ("identifier", "shorthand_property_identifier") and _TOKEN_NAME.match(m.text(node)):
                    if _token_presence_only(m, node):
                        continue
                    leaked = node
                    break
                if node.type == "property_identifier" and _TOKEN_NAME.match(m.text(node)) and node.parent is not None and node.parent.type == "member_expression":
                    if node.parent.child_by_field_name("property") == node and _token_presence_only(m, node.parent):
                        continue
                    leaked = node
                    break
            if leaked is not None:
                ctx.hit("leas-token-logged", m, call, f"token:{m.text(leaked)}", f"log:{m.callee_text(call)}", prov.of(leaked))
                break


# ---- A6 spoofable client IP --------------------------------------------------------------

SPOOFABLE = ("x-forwarded-for", "x-real-ip", "true-client-ip", "x-client-ip", "cf-connecting-ip", "forwarded",
             "x-cluster-client-ip", "fastly-client-ip", "x-forwarded", "forwarded-for", "x-originating-ip", "x-remote-ip",
             "x-remote-addr")
# Proxy-trust semantics only: an identifier joining trust with proxy/hop/ip/cidr/peer/forward, a `trust proxy` setting, hop/proxy
# counts, or a rightmost selection from the forwarded chain.
_TRUST_PARTNER = r"(?:[Pp]rox|PROX|[Hh]op|HOP|IPS?(?![a-z])|IPs(?![a-z])|Ips?(?![a-z])|_ips?(?![a-z])|[Cc]idr|CIDR|[Pp]eer|PEER|[Ff]orward|FORWARD)"
_TRUSTED = re.compile(
    rf"\b\w*(?:[Tt]rust|TRUST)\w*?{_TRUST_PARTNER}\w*|\b(?:ips?|\w*?{_TRUST_PARTNER})\w*(?:[Tt]rust|TRUST)\w*|"
    r"['\"]trust proxy['\"]|\bhops?\b|hopCount|proxyCount|PROXY_COUNT|numProxies|proxyAddr|isFromProxy|fromProxy")
_RIGHTMOST = re.compile(r"\.at\(\s*-\d+\s*\)|\.pop\(\)|length\s*-\s*\w")


def _rightmost_selected(m: sj.Module, node: Node) -> bool:
    """The forwarded chain read at node is reduced to its rightmost (proxy-appended) entries."""
    statement = m.enclosing_statement_text(node)
    if _RIGHTMOST.search(statement):
        return True
    declared = re.match(r"\s*(?:const|let|var)\s+(\w+)", statement)
    if not declared:
        return False
    outer = m.outer_functions(node)
    scope = m.text(outer[-1]) if outer else m.text(m.root)
    name = re.escape(declared.group(1))
    return any(re.search(rf"\b{name}\b", line) and _RIGHTMOST.search(line) for line in scope.splitlines())


@js
def spoofable_ip(ctx: Ctx, m: sj.Module) -> None:
    if m.dev_path():
        return
    module_text = m.text(m.root)
    for node in m.nodes("string"):
        value = m.text(node)[1:-1].lower()
        if value not in SPOOFABLE:
            continue
        parent = node.parent
        context = m.text(parent.parent) if parent is not None and parent.parent is not None else ""
        is_read = parent is not None and (
            parent.type == "arguments" and re.search(r"(get|header|getHeader)\s*$", m.text(parent.parent.child_by_field_name("function")) if parent.parent.type == "call_expression" else "")
            or parent.type == "subscript_expression"
            or parent.type == "array"
        )
        if not is_read:
            continue
        if parent.type == "array" and not re.search(r"header|ip|forward", m.enclosing_statement_text(node), re.I):
            continue
        outer = m.outer_functions(node)
        scope = m.text(outer[-1]) if outer else m.enclosing_statement_text(node)
        if _TRUSTED.search(scope) or (_TRUSTED.search(module_text) and _RIGHTMOST.search(module_text)) or _rightmost_selected(m, node):
            continue
        if re.search(r"(set|append|delete)\s*\(", context[:40]) and parent.type == "arguments":
            continue
        ctx.hit("leas-client-ip-spoofable-header", m, node, f"header:{value}", "client-ip")
    for node in m.nodes("member_expression"):
        prop = m.text(node.child_by_field_name("property")).lower()
        if prop.replace("_", "-") not in SPOOFABLE or not re.search(r"(^|\.)headers$", m.text(node.child_by_field_name("object"))):
            continue
        outer = m.outer_functions(node)
        scope = m.text(outer[-1]) if outer else m.enclosing_statement_text(node)
        if _TRUSTED.search(scope):
            continue
        ctx.hit("leas-client-ip-spoofable-header", m, node, f"header:{prop}", "client-ip")


# ---- A7 rate-limit bypass -----------------------------------------------------------------

_RATE_CONTEXT = re.compile(r"rate|limit|attempt|tries|throttl|lockout|locked|fail", re.I)
_LIMIT_KEYS = re.compile(r"^(take|limit|pageSize|page_size|perPage|per_page|first|top|size|count|max|maxResults)$")
_LIMIT_NAMES = re.compile(r"^(limit|take|pageSize|page_size|perPage|per_page|size|count|first|top|max|maxResults|n)$")
_CAPPED = re.compile(r"Math\.min|\.max\(\s*\d+|\bclamp|(>|>=)\s*(\d{2,}|MAX\w*|\w*_MAX|max\w*)|\bcap\w*\(")
_CHECK_CALL = re.compile(r"((fail\w*|attempt\w*|tries|lockouts?|strikes)\.(get|has)|isLocked|isBlocked|isLimited|isRateLimited|tooMany\w*|canAttempt|checkLock\w*|check\w*(Limit|Lock|Attempt)\w*|"
                         r"getFailures|getAttempts|[lL]imiter\.(check|isLimited|isBlocked|get|peek|status))$")
_COUNT_CALL = re.compile(r"(record\w*|increment\w*|incr|inc|registerFail\w*|addFail\w*|add\w*Attempt|track\w*Fail\w*|note\w*Fail\w*|"
                         r"consume|hit|penalty|fail\w*|bump\w*|[lL]imiter\.(consume|increment|hit|inc\w*|record\w*|penalty|add\w*))$")


_LIMIT_CONST = r"(?:[A-Z][A-Z0-9]*_)*(?:MAX|LIMIT)\w*|\w*_(?:MAX|LIMIT)\w*|max[A-Z_]\w*|\w*[Ll]imit\b|\w*Limit[A-Z]\w*|maximum\w*"


_VALUE_CALLS = {"Number", "parseInt", "parseFloat", "String", "split", "map", "trim", "parse", "atob", "from", "toString",
                "decodeURIComponent", "slice", "at", "filter", "max", "min", "floor", "ceil", "isNaN", "isFinite", "now"}


def _derived_names(m: sj.Module, node: Node, scope: str) -> set[str]:
    """Variables holding the value read at node, following declarations, destructuring and aliases (not store lookups)."""
    statement = m.enclosing_statement_text(node)
    declared = re.match(r"\s*(?:const|let|var)\s+(\{[^}]*\}|\[[^\]]*\]|\w+)", statement)
    if not declared:
        return set()
    rhs = statement[declared.end():].replace(m.text(node), "COOKIE")
    if any(c not in _VALUE_CALLS and c != "get" for c in re.findall(r"(\w+)\s*\(", rhs)):
        return set()
    queue = re.findall(r"\b[A-Za-z_]\w*\b", declared.group(1).split("=")[0] if declared.group(1)[0] != "{" else declared.group(1))
    names: set[str] = set()
    cookie_text = m.text(node)
    lines = [l for l in scope.splitlines() if cookie_text not in l]
    while queue:
        v = queue.pop()
        if v in names:
            continue
        names.add(v)
        for line in lines:
            alias = re.match(r"\s*(?:const|let|var)\s+(\{[^}]*\}|\[[^\]]*\]|\w+)\s*(?::[^=]+)?=\s*(.*)$", line)
            if alias and re.search(rf"\b{re.escape(v)}\b", alias.group(2)) and not _STORE_LOOKUP.search(alias.group(2)) and all(
                    c in _VALUE_CALLS for c in re.findall(r"(\w+)\s*\(", alias.group(2))):
                queue.extend(re.findall(r"\b[A-Za-z_]\w*\b", alias.group(1)))
    return names


def _cookie_rate_state(m: sj.Module, node: Node, scope_node: Node | None) -> bool:
    """A cookie value compared with a max/limit constant, or gating a 429 / too-many response, is rate-limit state."""
    scope = m.text(scope_node) if scope_node is not None else m.text(m.root)
    names = _derived_names(m, node, scope) | {"COOKIE"}
    text = scope.replace(m.text(node), "COOKIE")
    for v in names:
        v = re.escape(v)
        if re.search(rf"\b{v}\b[\w.?()]*\s*(>=|>|<=|<)\s*({_LIMIT_CONST})\b|\b({_LIMIT_CONST})\s*(>=|>|<=|<)\s*{v}\b", text):
            return True
    for statement in sj.walk(scope_node if scope_node is not None else m.root):
        if statement.type != "if_statement":
            continue
        condition = m.text(statement.child_by_field_name("condition")).replace(m.text(node), "COOKIE")
        if any(re.search(rf"\b{re.escape(v)}\b", condition) for v in names) and re.search(
                r"\b429\b|too\s*many", m.text(statement.child_by_field_name("consequence")), re.I):
            return True
    return False


def _direct_request_data(m: sj.Module, prov: sj.Provenance, node: Node | None, depth: int = 0) -> bool:
    """node is request body/query data through identifiers, members and destructuring only (no other call results)."""
    node = sj.strip(node)
    if node is None or depth > 8:
        return False
    source = prov._source(node)
    if source is not None:
        return bool(source & {"body", "query"} or any(l.startswith(("body:", "query:")) for l in source))
    if node.type in ("member_expression", "subscript_expression"):
        return _direct_request_data(m, prov, node.child_by_field_name("object"), depth + 1)
    if node.type == "binary_expression" and m.text(node.child_by_field_name("operator")) in ("??", "||"):
        return _direct_request_data(m, prov, node.child_by_field_name("left"), depth + 1)
    if node.type == "identifier":
        binding = m.resolve(node)
        if binding is None:
            return False
        if binding.kind == "param":
            labels = prov.of(node)
            return bool(labels & {"body", "query"})
        if binding.kind == "decl" and binding.node is not None:
            return _direct_request_data(m, prov, binding.node, depth + 1)
    return False


def _caller_value(cm: sj.Module, call: Node, index: int, prop: str | None) -> Node | None:
    args = cm.args(call)
    if index >= len(args):
        return None
    arg = sj.strip(args[index])
    if prop is None:
        return arg
    if arg is not None and arg.type == "object":
        for child in arg.named_children:
            if child.type == "pair" and cm.text(child.child_by_field_name("key")).strip("'\"") == prop:
                return child.child_by_field_name("value")
            if child.type == "shorthand_property_identifier" and cm.text(child) == prop:
                return child
        return None
    return arg


def _resolve_fn(m: sj.Module, callee: Node | None) -> tuple[sj.Module, Node] | None:
    """resolve_function, also following CommonJS `const { f } = require('./x')` bindings."""
    resolved = m.resolve_function(callee)
    if resolved is not None or callee is None:
        return resolved
    callee = sj.strip(callee)
    if callee is not None and callee.type == "identifier":
        binding = m.imports().get(m.text(callee))
        if binding is not None and binding.kind == "import":
            module = m.project.import_module(m, binding.source)
            if module is not None:
                target = module.top_function(binding.imported if binding.imported != "*" else "default")
                if target is not None:
                    return module, target
    return None


def _callers(m: sj.Module, fn: Node) -> list[tuple[sj.Module, Node]]:
    name = m.function_name(fn)
    if not name:
        return []
    result = []
    for module in [m] + m.project.importers(m):
        for call in module.calls():
            if call.type != "call_expression" or name not in module.callee_text(call):
                continue
            resolved = _resolve_fn(module, module.callee(call))
            if resolved is not None and resolved[1] == fn:
                result.append((module, call))
    return result


def _param_limits(ctx: Ctx, m: sj.Module) -> None:
    """A DB limit taken from a function parameter, uncapped in the function, whose callers pass request data uncapped."""
    prov = ctx.prov(m)
    sinks: list[tuple[Node, Node, str]] = []
    for pair in m.nodes("pair"):
        key = m.text(pair.child_by_field_name("key")).strip("'\"")
        if _LIMIT_KEYS.match(key) and pair.child_by_field_name("value") is not None:
            sinks.append((pair, pair.child_by_field_name("value"), f"db-limit:{key}"))
    for node in m.nodes("shorthand_property_identifier"):
        if _LIMIT_KEYS.match(m.text(node)) and node.parent is not None and node.parent.type == "object":
            sinks.append((node, node, f"db-limit:{m.text(node)}"))
    for call in m.calls():
        if call.type == "call_expression" and m.callee_name(call) in ("limit", "take") and m.args(call) and \
                m.callee(call).type == "member_expression" and not re.search(r"rate|limiter|throttl", m.callee_text(call), re.I):
            sinks.append((call, m.args(call)[0], f"db-limit:{m.callee_name(call)}"))
    for sink, value, label in sinks:
        value = sj.strip(value)
        while value is not None and value.type == "binary_expression" and m.text(value.child_by_field_name("operator")) in ("??", "||"):
            value = sj.strip(value.child_by_field_name("left"))
        if value is None or _echo_only(m, sink):
            continue
        prop = None
        root = value
        if value.type == "member_expression":
            prop = m.text(value.child_by_field_name("property"))
            root = sj.strip(value.child_by_field_name("object"))
        if root is None or root.type not in ("identifier", "shorthand_property_identifier"):
            continue
        binding = m.resolve_name(m.text(root), root)
        if binding is None or binding.kind != "param" or binding.function is None or m.is_handler(binding.function):
            continue
        if binding.path and prop is None:
            prop = binding.path[-1]
        fn = binding.function
        scope = scope_text(m, sink)
        if _CAPPED.search(scope) or not re.search(r"find|select|query|list|paginat|search|where|orderBy|limit|take", scope, re.I):
            continue
        for cm, call in _callers(m, fn):
            arg = _caller_value(cm, call, binding.index, prop)
            if arg is None:
                continue
            labels = ctx.prov(cm).of(arg)
            if not sj.user_controlled(labels) or "clamped" in labels:
                continue
            if _CAPPED.search(scope_text(cm, call)) or _CAPPED.search(cm.text(arg)):
                continue
            ctx.hit("leas-rate-limit-bypass", m, sink, sj.source_label(labels), label, labels,
                    origin=cm.origin(call, labels))
            break


_SUCCESS_HOOK = re.compile(r"^(after(Login|LogIn|SignIn|Signin|Authenticat\w*|Auth)|on\w*(Login|LogIn|SignIn|Signin|Auth\w*)Succe\w*|"
                           r"\w*(login|Login|signIn|SignIn)Succe\w*|onSuccess|on_success|after_login)$")
_NON_PRODUCT_PATH = re.compile(r"(^|/)(examples?|demos?|mocks?|__mocks__|fixtures?|stories)(/|$)|[._-](example|demo|mock)s?[._/-]", re.I)


def _success_only(m: sj.Module, node: Node) -> bool:
    """node sits inside a hook that only runs after a successful login."""
    current = node
    while current is not None:
        name = ""
        if current.type in sj.FUNCTIONS:
            name = m.function_name(current)
        elif current.type == "pair":
            name = m.text(current.child_by_field_name("key")).strip("'\"")
        elif current.type == "call_expression" and m.args(current):
            name = sj.string_value(m, m.args(current)[0]) or ""
        if name and _SUCCESS_HOOK.match(name):
            return True
        current = current.parent
    return False


def _echo_only(m: sj.Module, node: Node) -> bool:
    """node is part of an object that is only logged or echoed back in a response."""
    current = node.parent
    while current is not None and current.type in ("object", "pair", "array", "spread_element", "arguments", "parenthesized_expression"):
        current = current.parent
    if current is None or current.type != "call_expression":
        return False
    callee = m.callee_text(current)
    return bool(_LOG_CALL.match(callee) or re.search(r"(^|\.)(json|send|render|status|write|end)$|Response$", callee))


@js
def rate_limit(ctx: Ctx, m: sj.Module) -> None:
    if _NON_PRODUCT_PATH.search(m.name):
        return
    prov = ctx.prov(m)
    for node, name in _cookie_reads(ctx, m):
        scope = scope_text(m, node)
        outer = m.outer_functions(node)
        if re.search(r"attempt|tries|count|rate|limit|throttl|fail", name, re.I) or (
                _RATE_CONTEXT.search(name) and _RATE_CONTEXT.search(scope)) or _cookie_rate_state(m, node, outer[-1] if outer else None):
            ctx.hit("leas-rate-limit-bypass", m, node, f"cookie:{name}", "rate-limit-state")
    for node in m.nodes("member_expression", "shorthand_property_identifier_pattern", "pair_pattern"):
        if node.type == "member_expression":
            prop = m.text(node.child_by_field_name("property"))
            if not re.match(r"^(attempts?|tries|failCount|failures|retryCount|attemptCount|failedAttempts)$", prop):
                continue
            if not _direct_request_data(m, prov, node.child_by_field_name("object")):
                continue
        else:
            name = m.text(node if node.type == "shorthand_property_identifier_pattern" else node.child_by_field_name("key"))
            if not re.match(r"^(attempts?|tries|failCount|failures|retryCount|attemptCount|failedAttempts)$", name):
                continue
            decl = node.parent
            while decl is not None and decl.type not in ("variable_declarator", "required_parameter"):
                decl = decl.parent
            if decl is None or decl.type != "variable_declarator" or not _direct_request_data(m, prov, decl.child_by_field_name("value")):
                continue
        ctx.hit("leas-rate-limit-bypass", m, node, "body:attempts", "rate-limit-state")
    # Login limiter that is checked but never counts failures.
    login_file = re.search(r"log-?in|sign-?in|auth|session", m.name, re.I)
    checks = [c for c in m.calls() if c.type == "call_expression" and _CHECK_CALL.search(m.callee_text(c))]
    if checks and (login_file or re.search(r"login|signIn|authenticate", m.text(m.root), re.I)):
        text = m.text(m.root)
        sites: list[Node] = [c for c in m.calls() if c.type == "call_expression" and _COUNT_CALL.search(m.callee_text(c))]
        containers = set()
        for c in checks:
            callee = m.callee(c)
            if callee is not None and callee.type == "member_expression":
                containers.add(m.text(callee.child_by_field_name("object")))
        patterns = [rf"{re.escape(c)}\.(set|incr\w*|inc|increment|add|push|record\w*)\(|{re.escape(c)}\s*\[[^\]]+\]\s*(=|\+\+|\+=)"
                    for c in containers] + [r"\+\+|\+=\s*1|\.incr\(|\.incrby\("]
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                offset = len(text[:match.start()].encode("utf-8"))
                sites.append(m.root.descendant_for_byte_range(offset, offset))
        counted = any(site is not None and not _success_only(m, site) for site in sites)
        delegated = bool(re.search(r"\b(maxLoginAttempts|lockTime|maxFailedAttempts|lockoutDuration|maxFailedLogins)\s*:", text))
        if not counted and not delegated:
            ctx.hit("leas-rate-limit-bypass", m, checks[0], "login-failure", f"limiter-never-counts:{m.callee_text(checks[0])}")
    # Uncapped page size.
    for pair in m.nodes("pair"):
        key = m.text(pair.child_by_field_name("key")).strip("'\"")
        value = pair.child_by_field_name("value")
        if key == "defaultLimit":
            obj = pair.parent
            if obj is not None and not re.search(r"\bmaxLimit\b", m.text(obj)):
                ctx.hit("leas-rate-limit-bypass", m, pair, "config:defaultLimit", "list-endpoint-without-maxLimit", origin="public")
            continue
        if not _LIMIT_KEYS.match(key) or value is None or _echo_only(m, pair):
            continue
        labels = prov.of(value)
        if not (labels & {"body", "query"} or any(l.startswith(("query", "body")) for l in labels)) or "clamped" in labels:
            continue
        if _CAPPED.search(scope_text(m, pair)):
            continue
        if not re.search(r"find|select|query|list|paginat|search|get|where|orderBy|skip|offset", scope_text(m, pair), re.I):
            continue
        ctx.hit("leas-rate-limit-bypass", m, pair, sj.source_label(labels), f"db-limit:{key}", labels)
    for node in m.nodes("shorthand_property_identifier"):
        if not _LIMIT_KEYS.match(m.text(node)) or node.parent is None or node.parent.type != "object" or _echo_only(m, node):
            continue
        labels = prov.of(node)
        if not (labels & {"body", "query"} or any(l.startswith(("query", "body")) for l in labels)) or "clamped" in labels:
            continue
        scope = scope_text(m, node)
        if _CAPPED.search(scope) or not re.search(r"find|select|query|list|paginat|search|where|orderBy", scope, re.I):
            continue
        ctx.hit("leas-rate-limit-bypass", m, node, sj.source_label(labels), f"db-limit:{m.text(node)}", labels)
    # Limit passed through a service parameter from a caller that supplies request data.
    _param_limits(ctx, m)
    for call in m.calls():
        if call.type != "call_expression":
            continue
        args = m.args(call)
        if m.callee_name(call) in ("limit", "take", "top", "first") and args and m.callee(call).type == "member_expression":
            receiver = m.text(m.callee(call).child_by_field_name("object"))
            if re.search(r"rate|limiter|throttl", receiver, re.I) or sj.strip(args[0]).type == "template_string":
                continue
            labels = prov.of(args[0])
            if sj.user_controlled(labels) and "clamped" not in labels and not _CAPPED.search(scope_text(m, call)):
                ctx.hit("leas-rate-limit-bypass", m, call, sj.source_label(labels), f"db-limit:{m.callee_name(call)}", labels)
            continue
        if args and re.search(r"\bLIMIT\b", m.text(args[0]), re.I):
            candidates = []
            for node in sj.walk(args[0]):
                if node.type == "template_substitution" and node.named_children:
                    candidates.append(node.named_children[0])
            for extra in args[1:]:
                if extra.type == "array":
                    candidates.extend(c for c in extra.named_children if _LIMIT_NAMES.match(m.text(c).split(".")[-1]))
            for candidate in candidates:
                labels = prov.of(candidate)
                if sj.user_controlled(labels) and "clamped" not in labels and _LIMIT_NAMES.match(m.text(candidate).split(".")[-1]) and not _CAPPED.search(scope_text(m, call)):
                    ctx.hit("leas-rate-limit-bypass", m, candidate, sj.source_label(labels), "sql-limit", labels)
                    break


# ---- A11 session lifecycle ------------------------------------------------------------------

_REVOKE = re.compile(
    r"(delete|destroy|revoke|invalidate|remove|expire|end|kill|terminate|clear)\w*(Session|Token|Refresh)s?\b|"
    r"(session|Session|sessions|refresh\w*|Refresh\w*)\s*\.\s*(delete\w*|destroy|remove\w*|revoke\w*|del|invalidate\w*)|"
    r"tokenVersion|sessionVersion|token_version|passwordChangedAt|password_changed_at|logoutAll|signOut\w*(All|Everywhere|Others)|"
    r"revokeRefreshTokens|DELETE\s+FROM\s+\w*(session|token)|\.destroy\(|\bdel\(\s*[`'\"]?\w*sess|req\.logout|req\.session\.destroy|"
    r"auth\.signOut|signOut\(\s*\{|lucia\.invalidate\w*|invalidateSession\w*")
_COOKIE_CLEAR = re.compile(r"cookies?\(\)?\.delete|clearCookie|\.delete\(\s*['\"`]\w*|maxAge:\s*0|Max-Age=0|expires:\s*new Date\(0\)|"
                           r"[cC]lear\w*Cookie|delete\w*Cookie|remove\w*Cookie")
_PASSWORD_WRITE = re.compile(r"\b(password|passwordHash|hashedPassword|password_hash|hash|passwordDigest)\s*:\s*\w|SET\s+password\w*\s*=", re.I)
_LIFETIME = re.compile(r"absolute|MAX_SESSION|SESSION_MAX|MAX_\w*LIFETIME|sessionStart\w*|session_start\w*|started_?[aA]t|startedAt|auth_?time|"
                       r"orig_?iat|original_?[iI]at|max_?[lL]ifetime|lifetime|firstIssued\w*|initialIssued\w*|familyCreated\w*|"
                       r"family_created|absoluteExp\w*|hardExpiry|MAX_\w*AGE")
_ISSUE = re.compile(r"(sign|SignJWT|issue\w*|create\w*Token\w*|generate\w*Token\w*|mint\w*|encode)$")


@js
def session_lifecycle(ctx: Ctx, m: sj.Module) -> None:
    lower = m.name.lower()
    for fn in m.functions():
        if m.enclosing_function(fn) is not None:
            continue
        name = m.function_name(fn)
        body = m.text(fn)
        helpers = callee_texts(ctx, m, fn)
        route_logout = re.search(r"log-?out|sign-?out", lower) and (m.is_handler(fn) or m.is_exported(fn))
        named_logout = re.search(r"^(logout|logOut|signOut|signout|handleLogout|handleSignOut)$", name)
        if (route_logout or named_logout) and _COOKIE_CLEAR.search(body + helpers) and not _REVOKE.search(body + "\n" + helpers):
            ctx.hit("leas-session-revocation-gap", m, fn, "logout-request", "cookie-cleared-only",
                    origin="authenticated")
            continue
        # CSRF/XSRF token rotation is neither a credential change nor a session refresh.
        csrf_only = bool(re.search(r"csrf|xsrf", name + " " + lower, re.I) or re.search(r"csrf|xsrf", body, re.I)) and not re.search(
            r"passw|passwd|log_?out|sign_?out|refresh_?[tT]oken|refreshToken|session\.(regenerate|destroy)", body, re.I)
        if csrf_only:
            continue
        if _PASSWORD_WRITE.search(body) and re.search(r"reset|change|update|new_?[pP]assword|set_?[pP]assword", name + " " + lower + " " + body[:400], re.I):
            writes = [c for c in m.calls() if fn.start_byte <= c.start_byte < fn.end_byte and c.type == "call_expression"
                      and re.search(r"^(update\w*|save|set|findByIdAndUpdate|query|execute|\$executeRaw\w*|exec)$", m.callee_name(c))
                      and _PASSWORD_WRITE.search(m.text(c))]
            revoke_text = body + "\n" + helpers + "\n" + callers_text(ctx, m, writes[0]) if writes else ""
            if writes and not re.search(r"register|signup|sign_up|createUser|create_user|seed", name + lower, re.I) and not _revokes(ctx, revoke_text):
                ctx.hit("leas-session-revocation-gap", m, writes[0], "credential-change", "sessions-not-revoked",
                        origin="authenticated" if not re.search(r"reset|forgot", name + lower, re.I) else "public")
                continue
        if re.search(r"refresh", name + " " + lower, re.I):
            issues = [c for c in m.calls() if fn.start_byte <= c.start_byte < fn.end_byte and c.type in ("call_expression", "new_expression")
                      and (_ISSUE.search(m.callee_name(c) or m.callee_text(c)) or "SignJWT" in m.callee_text(c))]
            if issues and re.search(r"refresh", body, re.I) and not _LIFETIME.search(body + "\n" + helpers):
                ctx.hit("leas-session-revocation-gap", m, issues[0], "refresh-token", "reissued-without-absolute-cap",
                        origin="authenticated")
    # Localhost origins outside development.
    if m.dev_path():
        return
    for node in m.nodes("string", "template_string"):
        value = m.text(node)[1:-1]
        if not re.match(r"^https?://(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(:\d+|:\$\{[^}]+\})?/?$", value):
            continue
        statement = m.enclosing_statement_text(node)
        parent = node.parent
        if parent is None or parent.type not in ("array", "arguments", "pair", "binary_expression", "ternary_expression", "spread_element"):
            continue
        container_text = statement + " " + (m.text(parent.parent) if parent.parent is not None else "")
        if not re.search(r"origin|cors|allowed|trusted|csrf|whitelist|allowlist|allowList", container_text, re.I):
            continue
        if _dev_gated(m, node):
            continue
        ctx.hit("leas-cors-localhost-production", m, node, "literal:localhost-origin", "allowed-origins", origin="public")


_MARKER = re.compile(r"tokenVersion|sessionVersion|token_version|session_version|passwordChangedAt|password_changed_at")


def _marker_enforced(ctx: Ctx, marker: str) -> bool:
    """A version/changed-at marker is only revocation when some session or token check compares it."""
    cache = ctx.__dict__.setdefault("_marker_cache", {})
    if marker not in cache:
        cache[marker] = False
        for name in sorted(ctx.project.names):
            module = ctx.project.module(name)
            if module is None:
                continue
            for line in module.text(module.root).splitlines():
                if marker in line and not re.search(rf"{marker}\s*:", line) and re.search(r"[<>]=?|!==?|===?|isBefore|isAfter", line):
                    cache[marker] = True
                    break
            if cache[marker]:
                break
    return cache[marker]


def _revokes(ctx: Ctx, text: str) -> bool:
    for match in _REVOKE.finditer(text):
        marker = _MARKER.fullmatch(match.group(0))
        if marker is None or _marker_enforced(ctx, match.group(0)):
            return True
    return False


def _dev_gated(m: sj.Module, node: Node) -> bool:
    current = node.parent
    while current is not None and current.type != "program":
        if current.type in ("ternary_expression", "if_statement", "binary_expression", "conditional_type"):
            condition = current.child_by_field_name("condition") or current.child_by_field_name("left")
            if condition is not None and is_dev_condition(m.text(condition)):
                return True
        if current.type == "variable_declarator":
            name = m.text(current.child_by_field_name("name"))
            if re.search(r"dev|local|test", name, re.I):
                for usage in m.nodes("identifier"):
                    if m.text(usage) == name and usage.start_byte > current.end_byte:
                        if _dev_gated(m, usage):
                            return True
                return False
            for usage in m.nodes("identifier"):
                if m.text(usage) == name and usage.start_byte > current.end_byte and _dev_gated(m, usage):
                    return True
        current = current.parent
    return False


# ---- A14 privileged route checks only authentication ------------------------------------------------

_PRIVILEGED = re.compile(r"(^|/)(admin|internal|ops|logs?|metrics|debug|system|audit|manage|management|moderation|staff|"
                         r"superuser|backoffice|root|sudo|impersonat\w*)(/|$|\.|-|_)", re.I)


_LOG_RESOURCE = re.compile(
    r"\b(audit\w*|adminLogs?|activityLogs?|accessLogs?|securityEvents?|loginEvents?)\b|"
    r"['\"`](audit[\w-]*|admin-logs?|activity-logs?|access-logs?|security-events?|login-events?)['\"`]", re.I)
_SETTINGS_RESOURCE = re.compile(
    r"\b(systemSettings?|siteSettings?|globalSettings?|platformSettings?|featureFlags?|systemConfig\w*)\b|"
    r"['\"`](system-settings?|site-settings?|global-settings?|feature-flags?|system-config)['\"`]", re.I)
_READ_OP = re.compile(r"(^|\.)(find\w*|list\w*|get\w*|query|select|from|count|aggregate|export\w*|delete\w*|remove\w*|destroy|truncate)$")
_WRITE_OP = re.compile(r"(^|\.)(update\w*|upsert|set\w*|delete\w*|remove\w*|create\w*|insert\w*|put|patch|save|destroy)$")
_ALL_USERS = re.compile(r"\b(users?|accounts?|customers?|members?)\.(findMany|findAll|find|list\w*|export\w*)\s*\(\s*(\)|\{\s*(orderBy|select|take|skip|include|limit|offset|sort)\b)|"
                        r"\b(listUsers|getAllUsers|listAllUsers|exportUsers|exportAll\w*|fetchAllUsers)\s*\(", re.I)
_SERVER_ROUTER = re.compile(r"\bexpress\b|\bRouter\(|fastify|\bkoa\b|\bhono\b|@nestjs|next-connect|createRouter|itty-router")


def _privileged_resource(m: sj.Module, fn: Node) -> str:
    """A privileged resource the handler touches: reads of audit/event logs, writes of system settings, every user."""
    for call in m.calls():
        if call.type != "call_expression" or not (fn.start_byte <= call.start_byte < fn.end_byte):
            continue
        callee = m.callee_text(call)
        target = callee + " " + " ".join(m.text(a) for a in m.args(call)[:1])
        log = _LOG_RESOURCE.search(target)
        if log and _READ_OP.search(callee):
            return log.group(0).strip("'\"`")
        settings = _SETTINGS_RESOURCE.search(target)
        if settings and _WRITE_OP.search(callee):
            return settings.group(0).strip("'\"`")
        if _ALL_USERS.search(m.text(call)[:200]):
            return "all-users"
    return ""


def _wrapper_text(m: sj.Module, fn: Node) -> str:
    """Wrapper calls around a handler and the option objects passed to them (declared inline or elsewhere in the file)."""
    calls: list[Node] = []
    current = fn.parent
    while current is not None and current.type in ("arguments", "call_expression", "parenthesized_expression"):
        if current.type == "call_expression":
            calls.append(current)
        current = current.parent
    name = m.function_name(fn)
    if name and name not in sj.HTTP_METHODS:
        for call in m.calls():
            if call.type == "call_expression" and any(m.text(a) == name for a in m.args(call)):
                calls.append(call)
    parts = []
    for call in calls:
        parts.append(m.text(call))
        for arg in m.args(call):
            arg = sj.strip(arg)
            if arg is not None and arg.type == "identifier":
                binding = m.resolve(arg)
                if binding is not None and binding.kind == "decl" and binding.node is not None:
                    parts.append(m.text(binding.node))
            elif arg is not None and arg.type == "object":
                parts.append(m.text(arg))
    return "\n".join(parts)


def _route_handler(m: sj.Module, fn: Node) -> bool:
    """A server request handler: route-file export, server action, or a server-framework router registration."""
    if not m.is_handler(fn):
        return False
    name = m.function_name(fn)
    if m.is_route_file() and (name in sj.HTTP_METHODS or name in ("default", "handler") or m.use_server):
        return True
    current = fn.parent
    while current is not None and current.type in ("arguments", "call_expression", "parenthesized_expression"):
        current = current.parent
    if current is not None and current.type == "variable_declarator" and m.text(current.child_by_field_name("name")) in sj.HTTP_METHODS:
        return m.is_route_file()
    return bool(_SERVER_ROUTER.search(m.text(m.root)))


# A wrapper option/property key naming roles or permissions in any casing (requiredRoles, allowed_permissions, minRole) with a
# non-empty value configures an authorisation check.
_ROLE_OPTION = re.compile(r"(?:^|[{,\s])['\"]?\w*(?:role|permission)s?\w*['\"]?\s*:\s*"
                          r"(?!\[\s*\]|\{\s*\}|''|\"\"|``|null\b|undefined\b|false\b|0\b)[^\s,}]", re.I | re.M)


@js
def privileged_route(ctx: Ctx, m: sj.Module) -> None:
    file_privileged = bool(_PRIVILEGED.search(m.name.lower().replace("\\", "/")))
    for fn in m.functions():
        if not _route_handler(m, fn):
            continue
        route_path = ""
        call = fn.parent.parent if fn.parent is not None else None
        if call is not None and call.type == "call_expression":
            args = m.args(call)
            if args:
                route_path = sj.string_value(m, args[0]) or ""
        resource = ""
        if not (file_privileged or (route_path and _PRIVILEGED.search(route_path.lower()))):
            resource = _privileged_resource(m, fn)
            if not resource:
                continue
        text = declaration_text(m, fn) + "\n" + callee_texts(ctx, m, fn) + "\n" + _wrapper_text(m, fn)
        if call is not None and call.type == "call_expression":
            text += "\n" + m.text(call)
        # Rejection names (UnauthorizedError, isUnauthorized) describe a failed login, not a role check.
        role_text = re.sub(r"\w*[Uu]n[Aa]uthori[sz]\w*", "", _strip_strings(text))
        if not sj.AUTHN.search(text) or sj.ROLE.search(role_text) or _ROLE_OPTION.search(_wrapper_text(m, fn).replace(m.text(fn), "")):
            continue
        sink = f"route:{route_path or m.name}" + (f":{resource}" if resource else "")
        ctx.hit("leas-privileged-route-authn-only", m, fn, "session:authenticated", sink, origin="authenticated")


_ACCESS_KEYS = {"read", "create", "update", "delete", "readVersions", "unlock", "admin"}
_AUTHN_ONLY = re.compile(r"^(Boolean\(\s*(\w+\.)?user\s*\)|!!\s*(\w+\.)?user|(\w+\.)?user\s*(!=|!==)\s*(null|undefined)|"
                         r"(\w+\.)?user\s*\?\s*true\s*:\s*false)$")


def _access_body(m: sj.Module, node: Node) -> str | None:
    target = node
    if target.type == "identifier":
        resolved = m.resolve_function(target)
        if resolved is None:
            return None
        module, target = resolved
        m = module
    if target.type not in ("arrow_function", "function_expression", "function"):
        return None
    body = target.child_by_field_name("body")
    if body is None:
        return None
    text = m.text(body).strip()
    block = re.fullmatch(r"\{\s*return\s+(.+?);?\s*\}", text, re.S)
    return (block.group(1) if block else text).strip().rstrip(";").strip("() ")


@js
def privileged_collection(ctx: Ctx, m: sj.Module) -> None:
    for pair in m.nodes("pair"):
        if m.text(pair.child_by_field_name("key")).strip("'\"") != "access":
            continue
        access = pair.child_by_field_name("value")
        holder = pair.parent
        if access is None or access.type != "object" or holder is None:
            continue
        slug = ""
        for sibling in holder.named_children:
            if sibling.type == "pair" and m.text(sibling.child_by_field_name("key")).strip("'\"") in ("slug", "name", "path"):
                slug = sj.string_value(m, sibling.child_by_field_name("value")) or ""
        if not _PRIVILEGED.search("/" + slug.lower()):
            continue
        for op in access.named_children:
            if op.type != "pair" or m.text(op.child_by_field_name("key")).strip("'\"") not in _ACCESS_KEYS:
                continue
            body = _access_body(m, op.child_by_field_name("value"))
            if body is not None and _AUTHN_ONLY.match(body):
                key = m.text(op.child_by_field_name("key"))
                ctx.hit("leas-privileged-route-authn-only", m, op, "session:authenticated", f"collection:{slug}.{key}",
                        origin="authenticated")


def _strip_strings(text: str) -> str:
    return re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", "''", text)
