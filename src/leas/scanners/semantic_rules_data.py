"""Randomness, account enumeration, secret comparison, prototype pollution, SVG serving and data-layer detectors
(V12 V13 V15 V17 PG7 PG8 PG13)."""

from __future__ import annotations

import re

from tree_sitter import Node

from . import semantic_js as sj
from .semantic_rules import Ctx, callers_text, fn_text, is_dev_condition, js, scope_text
from .semantic_rules_web import _ancestors, _dev_gated, _pair_key, _statement, _strings


# ---- V12 insecure randomness -------------------------------------------------------------------

_SECURITY_WORD = re.compile(r"(token|secret|nonce|otp|\bcode\b|Code\b|salt|password|passwd|\bkey\b|Key\b|session|csrf|xsrf|"
                            r"Token|Secret|Nonce|Salt|Password|Session|Csrf|"
                            r"\buuid|Uuid|reset|verif|auth|invite|api_?key|signature|pin\b|Pin\b|challenge|temp\w*Pass|state\b|"
                            r"referral|Referral|coupon|Coupon)")
_BENIGN_RANDOM = re.compile(r"(jitter|delay|backoff|retry|animation|color|colour|confetti|shuffle|sample|timeout|particle|"
                            r"position|offset|angle|hue|opacity|placeholder|skeleton|\bx\b|\by\b|width|height|rotate|"
                            r"idempoten|reservation|correlation|request_?id|\breq_?id|trace|span_?id|analytics|tracking|telemetry|"
                            r"metric|sampl)", re.I)
_STRONG_SECRET = re.compile(r"(token|secret|nonce|csrf|xsrf|otp|password|passwd|salt|api_?key)", re.I)


@js
def insecure_random(ctx: Ctx, m: sj.Module) -> None:
    for call in m.calls():
        if m.callee_text(call) != "Math.random":
            continue
        comparison = call.parent
        while comparison is not None and comparison.type == "parenthesized_expression":
            comparison = comparison.parent
        if comparison is not None and comparison.type == "binary_expression" and \
                m.text(comparison.child_by_field_name("operator")) in ("<", "<=", ">", ">="):
            continue  # probabilistic sampling (`if (Math.random() < 0.01)`), not a generated value
        fn = m.enclosing_function(call)
        # an anonymous callback (map/from/replace) inherits the naming of the function it is written in
        while fn is not None and not m.function_name(fn) and fn.parent is not None and fn.parent.type == "arguments" and \
                m.enclosing_function(fn) is not None:
            fn = m.enclosing_function(fn)
        fn_body = m.text(fn) if fn is not None else m.text(_statement(call))
        statement = m.text(_statement(call))
        name = m.function_name(fn) if fn is not None else ""
        holder = ""
        for parent in _ancestors(call):
            if parent.type == "variable_declarator":
                holder = m.text(parent.child_by_field_name("name"))
                break
            if parent.type in sj.FUNCTIONS and parent == fn:
                break
        fallback = re.search(r"crypto\.(getRandomValues|randomUUID|randomBytes|randomInt)|webcrypto", fn_body)
        naming = f"{name} {holder}"
        callers = ""
        if fn is not None and not _SECURITY_WORD.search(naming + " " + statement):
            callers = " ".join(m2.text(c.parent) if c.parent is not None else "" for m2, c in m.callers(fn))
        evidence = naming + " " + statement + " " + callers
        if _BENIGN_RANDOM.search(naming + " " + statement) and not fallback:
            continue
        if _ui_module(m) and not fallback and not _STRONG_SECRET.search(naming + " " + statement):
            continue  # component-local keys/ids for rendering
        if fallback or _SECURITY_WORD.search(evidence) or re.search(r"toString\(\s*36\s*\)", fn_body) and _SECURITY_WORD.search(
                m.name):
            ctx.hit("leas-insecure-random-security", m, call, "random:math", f"security-value:{(holder or name or 'value')[:40]}")


# ---- V13 account enumeration -------------------------------------------------------------------

_EXISTS_MSG = re.compile(r"already (exists|registered|in use|taken|have an account)|(email|user(name)?|account) (is )?(already|taken|exists)|"
                         r"exists already", re.I)
_NOT_FOUND_MSG = re.compile(r"(no (such )?(user|account)|(user|account|email)( was)? not found|does ?n[o']t exist|"
                            r"(could|can)(\s*not|n'?t) (find|locate) (an? |that |the |your |this )?(user|account|email)|"
                            r"not registered|unknown (user|email|account)|no account)", re.I)
_PASSWORD_MSG = re.compile(r"(incorrect|wrong|invalid) password|password (is )?(incorrect|wrong|invalid)", re.I)
_LOOKUP = re.compile(r"(find\w*|get\w*By\w*|count|exists|lookup|select|query|getUser|fetchUser)\s*\(", re.I)


def _response_context(m: sj.Module, node: Node) -> bool:
    for parent in _ancestors(node):
        if parent.type in ("return_statement", "throw_statement"):
            return True
        if parent.type in ("call_expression",):
            callee = m.callee_text(parent)
            if re.search(r"(log|logger|console|debug|info|warn|trace)\b", callee, re.I):
                return False
            if re.search(r"(json|send|status|Response|NextResponse|error|redirect|fail|reply|render|Error)", callee):
                return True
        if parent.type == "new_expression":
            return True
        if parent.type in sj.FUNCTIONS:
            return False
    return False


_IDENT_LOOKUP = re.compile(r"(find\w*|get\w*By\w*|count|exists|lookup|select|query|where)\s*\([^;]{0,160}?"
                           r"\b(email|username|userName|login|phone|phoneNumber|mobile|handle)\b", re.I)
_REQUEST_INPUT = re.compile(r"\b(req|request|ctx\.request|event)\.(body|query)|\.json\(\)|formData\(\)|searchParams|\bbody\b|"
                            r"\binput\b|\bargs\b|\bcredentials\b|\bvalues\b|\bdata\.(email|username)", re.I)
_PUBLIC_FLOW = re.compile(r"(log-?in|sign-?in|sign-?up|register|forgot|reset|magic|verify|verification|password|otp|"
                          r"passwordless|recover|invite)", re.I)


def _public_identifier_lookup(ctx: Ctx, m: sj.Module, node: Node) -> bool:
    """An account looked up by a request-supplied identifier (email/username/phone) in a public flow."""
    if m.operator_path() or m.dev_path():
        return False
    scope = scope_text(m, node)
    context = scope + "\n" + callers_text(ctx, m, node, 1)
    if not _IDENT_LOOKUP.search(context) or not _REQUEST_INPUT.search(context):
        return False
    if sj.AUTHN.search(scope) and not _PUBLIC_FLOW.search(m.name + " " + scope[:400]) and not re.search(r"(^|/)auth(/|\.)", m.name):
        return False  # a signed-in user's own record, not a probe for someone else's account
    return True


@js
def account_enumeration(ctx: Ctx, m: sj.Module) -> None:
    for node in _strings(m):
        value = sj.literal_string(m, node) or m.text(node)
        if re.search(r"\bif\b[^.]*\b(exists?|registered)\b|\b(may|might|could)\b[^.]*exist", value, re.I):
            continue
        exists = _EXISTS_MSG.search(value)
        missing = _NOT_FOUND_MSG.search(value)
        if not exists and not missing:
            continue
        if not _response_context(m, node):
            continue
        scope = scope_text(m, node)
        if not _LOOKUP.search(scope + callers_text(ctx, m, node, 1)) or not re.search(r"(email|user|account|login|username)", scope, re.I):
            continue
        if not _public_identifier_lookup(ctx, m, node):
            continue
        ctx.hit("leas-account-enumeration", m, node, "body:email", "response:" + ("account-exists" if exists else "account-missing"))
    for call in m.calls():
        if m.callee_name(call) != "status":
            continue
        args = m.args(call)
        if not args or m.text(args[0]) not in ("404", "409"):
            continue
        scope = scope_text(m, call)
        statement = m.text(_statement(call))
        if not re.search(r"(register|signup|sign-up|forgot|reset|login|signin|password)", m.name + " " + scope[:400], re.I):
            continue
        if not re.search(r"(email|username)", scope) or not _LOOKUP.search(scope):
            continue
        if_parent = next((p for p in _ancestors(call) if p.type == "if_statement"), None)
        if if_parent is None or not re.search(r"(user|account|existing|found|exists|record)", m.text(if_parent.child_by_field_name("condition")), re.I):
            continue
        if _EXISTS_MSG.search(statement) or _NOT_FOUND_MSG.search(statement):
            continue  # already reported via the message literal
        if not _public_identifier_lookup(ctx, m, call):
            continue
        ctx.hit("leas-account-enumeration", m, call, "body:email", f"response:status-{m.text(args[0])}")
    for call in m.nodes("call_expression", "new_expression"):
        text = m.text(call)
        if not re.match(r"(NextResponse\.json|Response\.json|new Response|res\.status|json)\b", text):
            continue
        match = re.search(r"status\s*:\s*(404|409)", text)
        if not match:
            continue
        scope = scope_text(m, call)
        if_parent = next((p for p in _ancestors(call) if p.type == "if_statement"), None)
        if if_parent is None or not re.search(r"(user|account|existing|found|exists)", m.text(if_parent.child_by_field_name("condition")), re.I):
            continue
        if not re.search(r"(email|username)", scope) or _EXISTS_MSG.search(text) or _NOT_FOUND_MSG.search(text):
            continue
        if not _public_identifier_lookup(ctx, m, call):
            continue
        ctx.hit("leas-account-enumeration", m, call, "body:email", f"response:status-{match.group(1)}")


_SECRET_SIDE = re.compile(r"(secret|token|signature|sig|hmac|digest|api_?key|apikey|password|passwd|passcode|otp|csrf\w*|"
                          r"nonce|mac|hash|x-api-key|x-\w+-token|x-\w+-signature|authorization)$", re.I)
_NOT_SECRET = re.compile(r"(type|kind|name|field|length|count|header|prefix|algorithm|alg|status|id|exists|enabled|url)$", re.I)


def _last_segment(m: sj.Module, node: Node) -> str:
    node = sj.strip(node)
    if node is None:
        return ""
    if node.type == "subscript_expression":
        return sj.string_value(m, node.child_by_field_name("index")) or ""
    if node.type == "call_expression" and m.callee_name(node) in ("get", "header", "getHeader") and m.args(node):
        return sj.string_value(m, m.args(node)[0]) or ""
    parts = [p for p in re.split(r"[.\[\]'\"?()!]+", m.text(node)) if p]
    return parts[-1] if parts else ""


_TOOLING_PATH = re.compile(r"(^|/)(scripts?|tools|documents?|docs?|examples?)(/|$)|(^|/)verify[\w.-]*(/|$)", re.I)
_SECRET_WORDS = {"secret", "secrets", "key", "keys", "apikey", "token", "tokens", "signature", "signatures", "sig", "hmac", "digest",
                 "password", "passwords", "passcode", "otp", "credential", "credentials", "nonce", "mac"}


def _ui_module(m: sj.Module) -> bool:
    """A client/component file where equality drives render state rather than authentication."""
    if not re.search(r"\.(tsx|jsx)$", m.name) or m.use_server or m.is_route_file():
        return False
    return not re.search(r"(^|/)(api|server)(/|$)", m.name)


def _secret_named_function(m: sj.Module, fn: Node | None) -> bool:
    if fn is None:
        return False
    words = {w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", m.function_name(fn))}
    return bool(words & _SECRET_WORDS)


def _param_pair(m: sj.Module, left: Node, right: Node) -> bool:
    """Two distinct parameters of a helper whose name says it matches secrets (keysMatch(a, b) -> a === b)."""
    if left.type != "identifier" or right.type != "identifier" or m.text(left) == m.text(right):
        return False
    bindings = [m.resolve(left), m.resolve(right)]
    if any(b is None or b.kind != "param" for b in bindings) or bindings[0].function != bindings[1].function:
        return False
    fn = bindings[0].function
    return m.enclosing_function(left) == fn and _secret_named_function(m, fn) and "timingSafeEqual" not in m.text(fn)


@js
def secret_compare(ctx: Ctx, m: sj.Module) -> None:
    if _ui_module(m) or m.dev_path() or _TOOLING_PATH.search(m.name):
        return
    for node in m.nodes("binary_expression"):
        op = m.text(node.child_by_field_name("operator"))
        if op not in ("===", "!==", "==", "!="):
            continue
        left, right = sj.strip(node.child_by_field_name("left")), sj.strip(node.child_by_field_name("right"))
        if left is None or right is None:
            continue
        literal_types = ("string", "template_string", "number", "null", "undefined", "true", "false")
        if left.type in literal_types or right.type in literal_types or m.text(left) == "undefined" or m.text(right) == "undefined":
            continue
        if re.match(r"typeof\b", m.text(left)) or re.match(r"typeof\b", m.text(right)):
            continue
        names = (_last_segment(m, left), _last_segment(m, right))
        if _param_pair(m, left, right):
            labels = ctx.prov(m).of(left) | ctx.prov(m).of(right)
            ctx.hit("leas-secret-nonconstant-compare", m, node, sj.source_label(labels, "param:secret"),
                    f"compare:{op}:{m.function_name(m.enclosing_function(node))[:40]}", labels)
            continue
        if not any(_SECRET_SIDE.search(n) and not _NOT_SECRET.search(n) for n in names):
            # a plain local is judged by the value it was declared from (e.g. an env API key)
            derived = []
            for side in (left, right):
                binding = m.resolve(side) if side.type == "identifier" else None
                if binding is not None and binding.kind == "decl" and binding.node is not None and not binding.path and \
                        sj.strip(binding.node) is not None and sj.strip(binding.node).type in ("member_expression", "subscript_expression",
                                                                                              "call_expression"):
                    derived.append(_last_segment(m, binding.node))
            if not any(_SECRET_SIDE.search(n) and not _NOT_SECRET.search(n) for n in derived):
                continue
        if any(re.search(r"\.length$|\.(role|id|status|type)$", m.text(side)) for side in (left, right)):
            continue
        labels = ctx.prov(m).of(left) | ctx.prov(m).of(right)
        ctx.hit("leas-secret-nonconstant-compare", m, node, sj.source_label(labels, "param"), f"compare:{op}", labels)


# ---- V15 prototype pollution ---------------------------------------------------------------------

_PROTO_GUARD = re.compile(r"__proto__|['\"]constructor['\"]|['\"]prototype['\"]|Object\.create\(\s*null\s*\)|new Map\b|"
                          r"isSafeKey|isPrototypePolluted|FORBIDDEN_KEYS|UNSAFE_KEYS|BLOCKED_KEYS|DANGEROUS_KEYS|hasOwn\w*\(\s*Object\.prototype")


def _guard_text(ctx: Ctx, m: sj.Module, fn: Node) -> str:
    from .semantic_rules_auth import callee_texts
    text = m.text(fn) + callee_texts(ctx, m, fn, 1)
    for ident in sj.walk(fn):
        if ident.type == "identifier":
            binding = m.resolve(ident)
            if binding is not None and binding.kind == "decl" and binding.node is not None and binding.node.start_byte < fn.start_byte:
                text += " " + m.text(binding.node)
    return text


def _owned_by(m: sj.Module, node: Node, fn: Node) -> bool:
    """True when node runs in fn itself or in callbacks (forEach/reduce/...) passed as arguments inside fn."""
    current = m.enclosing_function(node)
    while current is not None and current != fn:
        if current.parent is None or current.parent.type != "arguments":
            return False
        current = m.enclosing_function(current)
    return current == fn


@js
def prototype_pollution(ctx: Ctx, m: sj.Module) -> None:
    for fn in m.functions():
        name = m.function_name(fn)
        body = m.body(fn)
        if body is None:
            continue
        fn_body = m.text(fn)
        recursive = bool(name) and re.search(rf"\b{re.escape(name)}\s*\(", m.text(body))
        walks_keys = re.search(r"for\s*\(\s*(const|let|var)\s+\w+\s+in\b|Object\.(keys|entries)\(|\.split\(\s*['\"][./\[\]]['\"]\s*\)|"
                               r"for\s*\(\s*(const|let|var)\s*\[", fn_body)
        if not walks_keys:
            continue
        mergey = recursive or re.search(r"(merge|extend|assign|set|deep|clone|defaults|patch|apply|path|nested|expand|unflatten)",
                                        name, re.I) or re.search(r"\.split\(", fn_body)
        if not mergey:
            continue
        sink = None
        for node in sj.walk(body):
            if node.type != "assignment_expression" or not _owned_by(m, node, fn):
                continue
            left = node.child_by_field_name("left")
            if left is None or left.type != "subscript_expression":
                continue
            index = sj.strip(left.child_by_field_name("index"))
            if index is None or index.type in ("string", "number"):
                continue
            if not _descends(m, fn, name, left):
                continue  # writes into a fresh/flat result object, not down an existing object's key path
            sink = node
            break
        if sink is None or _PROTO_GUARD.search(_guard_text(ctx, m, fn)):
            continue
        if not _influenced(ctx, m, fn, name):
            continue
        labels = ctx.prov(m).of(sink.child_by_field_name("right"))
        ctx.hit("leas-prototype-pollution-merge", m, sink, sj.source_label(labels, "param:source"), f"assign:{name or 'merge'}[key]", labels)


def _descends(m: sj.Module, fn: Node, name: str, left: Node) -> bool:
    """The written object is reached through keys of an existing object (target[key] recursion or cursor = cursor[key])."""
    obj = sj.strip(left.child_by_field_name("object"))
    if obj is None:
        return False
    if obj.type == "subscript_expression":
        inner = sj.strip(obj.child_by_field_name("index"))
        return inner is not None and inner.type not in ("string", "number")
    base = m.text(obj)
    if re.search(rf"(?<![\w.]){re.escape(base)}\s*=\s*\(?\s*{re.escape(base)}\s*\[", m.text(fn)):
        return True
    binding = m.resolve(obj) if obj.type == "identifier" else None
    if binding is None or binding.kind != "param" or binding.function != fn or not name:
        return False
    for call in sj.walk(fn):
        if call.type != "call_expression" or m.callee_name(call) != name:
            continue
        args = m.args(call)
        if binding.index >= len(args):
            continue
        arg = sj.strip(args[binding.index])
        text = m.text(arg)
        if arg is not None and arg.type == "identifier":
            decl = m.resolve(arg)
            if decl is not None and decl.kind == "decl" and decl.node is not None:
                text = m.text(decl.node)
        if re.match(rf"\(?\s*{re.escape(base)}\s*\[", text):
            return True
    return False


_INPUT_MARKERS = re.compile(r"JSON\.parse|\breq\.|\brequest\.|searchParams|URLSearchParams|\.body\b|\.query\b|process\.argv|"
                            r"location\.|\.json\(\)|formData\(|postMessage|localStorage")


def _influenced(ctx: Ctx, m: sj.Module, fn: Node, name: str) -> bool:
    """The merged source can carry attacker keys: an exported utility or data parsed from input reaches it."""
    if m.is_exported(fn) or (name and re.search(rf"(module\.)?exports\b[^;]*\b{re.escape(name)}\b", m.text(m.root))):
        return True
    return bool(_INPUT_MARKERS.search(m.text(m.root) + callers_text(ctx, m, fn, 2)))


# ---- V17 SVG without sandbox ----------------------------------------------------------------------

_SVG = re.compile(r"image/svg\+xml|\bsvg\b", re.I)
_DYNAMIC = re.compile(r"readFile|createReadStream|download|storage|bucket|getObject|blob|upload|Buffer|fetch\(|params|"
                      r"searchParams|\.data\b|media|file|query|body|findUnique|findOne|findById|\.get\(", re.I)


_UPLOAD_CONTEXT = re.compile(r"multer|formidable|busboy|\bupload\s*:|\.single\(|\.fields\(|putObject|PutObjectCommand|writeFile|"
                             r"createWriteStream|\.upload\(|staticDir|express\.static|sendFile|fileFilter|saveFile|\.store\(|"
                             r"uploadthing|createUploadthing|handleUpload")
_OUTBOUND = re.compile(r"^(fetch|axios(\.\w+)?|got(\.\w+)?|ky(\.\w+)?|superagent(\.\w+)?|\w*[hH]ttp[sS]?\.request|\w*(client|api|Api|Client)"
                       r"\.(post|put|patch|request))$")


def _outbound(m: sj.Module, node: Node) -> bool:
    """The node is part of an outgoing HTTP request (headers of a fetch/axios call), not a response we serve."""
    for parent in _ancestors(node):
        if parent.type in sj.FUNCTIONS:
            return False
        if parent.type in ("call_expression", "new_expression"):
            callee = m.callee_text(parent) if parent.type == "call_expression" else m.text(parent.child_by_field_name("constructor"))
            if _OUTBOUND.match(callee) or callee == "Request":
                return True
    return False


def _upload_context(m: sj.Module, extra: str = "") -> bool:
    related = m.text(m.root) + extra + " ".join(other.text(other.root) for other in m.project.importers(m))
    return bool(_UPLOAD_CONTEXT.search(related))


def _serve_guarded(m: sj.Module, extra: str = "") -> bool:
    related = [m.text(m.root), extra] + [other.text(other.root) for other in m.project.importers(m)]
    for binding in m.imports().values():
        other = m.project.import_module(m, binding.source) if binding.source.startswith((".", "@/", "~/")) else None
        if other is not None:
            related.append(other.text(other.root))
    return bool(re.search(r"sandbox|attachment", " ".join(related)))


@js
def svg_sandbox(ctx: Ctx, m: sj.Module) -> None:
    module_text = m.text(m.root)
    ui = _ui_module(m)
    for node in _strings(m):
        variants = [m.text(node)] + sj.string_variants(m, node)
        if not any("svg+xml" in v for v in variants):
            continue
        if any(re.search(r"data:image/svg\+xml", v) for v in variants) or ui or _outbound(m, node):
            continue  # inline decorative data URI, client component, or an outgoing request's content type
        parent_array = next((p for p in _ancestors(node) if p.type == "array"), None)
        pair = next((p for p in _ancestors(node) if p.type == "pair"), None)
        key = _pair_key(m, pair)
        if parent_array is not None and re.search(r"(mime|accept|allowed|types|extensions)", key + m.text(parent_array.parent), re.I):
            if not _serve_guarded(m) and _upload_context(m):
                ctx.hit("leas-svg-without-sandbox", m, node, "body:upload", "upload-allowlist:svg")
            continue
        scope = scope_text(m, node)
        if re.search(r"sandbox|attachment", scope + callers_text(ctx, m, node, 1)):
            continue
        if not re.search(r"content-type|contentType|setHeader|\.type\(|headers|\.set\(|\.header\(", scope, re.I):
            continue
        if not _DYNAMIC.search(scope):
            continue
        ctx.hit("leas-svg-without-sandbox", m, node, "param:stored-file", "response:inline-svg")
    for pair in m.nodes("pair"):
        key = _pair_key(m, pair)
        if key == "dangerouslyAllowSVG" and m.text(pair.child_by_field_name("value")).strip() == "true":
            obj = pair.parent
            if not re.search(r"contentSecurityPolicy[^,}]*sandbox", m.text(obj)):
                ctx.hit("leas-svg-without-sandbox", m, pair, "query:image-url", "image-optimizer:svg")
        if key in ("mimeTypes", "allowedMimeTypes", "accept", "allowedTypes", "acceptedFileTypes") and not ui:
            value = pair.child_by_field_name("value")
            # a preset held in a local const or imported from a sibling module is judged by its contents
            value_text = _expand(m, value)
            referenced = value_text[len(m.text(value)):]
            if re.search(r"['\"]image/\*['\"]|['\"]\*/\*['\"]|\.svg\b|image/svg\+xml", value_text) and \
                    not _serve_guarded(m, referenced) and _upload_context(m):
                ctx.hit("leas-svg-without-sandbox", m, pair, "body:upload", "upload-allowlist:image-wildcard")
    for call in m.calls():
        if m.callee_name(call) in ("sendFile", "download", "static") or not re.search(r"\.svg['\"]", m.text(call)):
            continue
    _stored_content_type(ctx, m)
    _image_prefix_upload(ctx, m)


_STORED_TYPE = re.compile(r"(mime_?type|mimetype|content_?type|contentType|\btype)$", re.I)


def _stored_content_type(ctx: Ctx, m: sj.Module) -> None:
    """A response whose Content-Type is copied from a stored record (so an uploaded SVG is served inline) without sandbox."""
    candidates: list[tuple[Node, Node]] = []
    for pair in m.nodes("pair"):
        if _pair_key(m, pair).lower() == "content-type":
            candidates.append((pair, pair.child_by_field_name("value")))
    for call in m.calls():
        args = m.args(call)
        if m.callee_name(call) in ("setHeader", "set", "header", "writeHead") and len(args) >= 2 and \
                (sj.string_value(m, args[0]) or "").lower() == "content-type":
            candidates.append((call, args[1]))
        elif m.callee_name(call) in ("type", "contentType") and len(args) == 1 and re.match(r"res\b|response\b|reply\b", m.callee_text(call)):
            candidates.append((call, args[0]))
    for anchor, value in candidates:
        value = sj.strip(value)
        if value is None or value.type not in ("member_expression", "subscript_expression") or sj.string_value(m, value) is not None:
            continue
        if _outbound(m, anchor) or _ui_module(m):
            continue
        if not _STORED_TYPE.search(_last_segment(m, value)) or re.match(r"(req|request)\.", m.text(value)):
            continue
        scope = scope_text(m, anchor)
        if re.search(r"sandbox|attachment|svg", scope + callers_text(ctx, m, anchor, 1), re.I) or not _DYNAMIC.search(scope):
            continue
        ctx.hit("leas-svg-without-sandbox", m, anchor, "param:stored-file", "response:stored-content-type-inline")


def _image_prefix_upload(ctx: Ctx, m: sj.Module) -> None:
    """An upload filter admitting any image/* type (SVG included) while nothing serving the files adds sandbox/attachment."""
    for call in m.calls():
        args = m.args(call)
        name = m.callee_name(call)
        if name == "startsWith" and args and sj.string_value(m, args[0]) == "image/":
            receiver = m.text(m.callee(call))
        elif name in ("test", "match") and args and re.match(r"/\^?image\\?/", m.text(m.callee(call) if name == "test" else args[0])):
            receiver = m.text(args[0] if name == "test" else m.callee(call))
        else:
            continue
        if not re.search(r"mime|content_?type|contentType|\.type\b", receiver, re.I):
            continue
        fn = m.enclosing_function(call)
        local = m.text(fn) if fn is not None else m.text(_statement(call))
        if re.search(r"svg", local, re.I):
            continue
        served = m.text(m.root) + " ".join(other.text(other.root) for other in m.project.importers(m))
        if re.search(r"sandbox|attachment", served, re.I) or not _UPLOAD_CONTEXT.search(served):
            continue  # nothing stores/serves the accepted files (e.g. images forwarded to an external API)
        ctx.hit("leas-svg-without-sandbox", m, call, "body:upload", "upload-filter:image-prefix")


# ---- PG7 database clients without TLS ---------------------------------------------------------------

_DB_CTOR = {
    "Pool": ("pg", "mysql"), "Client": ("pg",), "createPool": ("mysql",), "createConnection": ("mysql", "typeorm"),
    "MongoClient": ("mongodb",), "connect": ("mongoose", "mongodb"), "knex": ("knex",), "Knex": ("knex",),
    "postgres": ("postgres",), "PrismaPg": ("@prisma/adapter-pg",), "postgresAdapter": ("db-postgres",),
    "Sequelize": ("sequelize",), "createClient": ("@libsql", "redis"), "DataSource": ("typeorm",), "neon": ("@neondatabase",),
}
_TLS_ON = re.compile(r"\bssl\s*:\s*(?!false\b)|\btls\s*:\s*true|sslmode=(require|verify)|ssl=true|\bssl\s*:\s*\{|tls=true|"
                     r"rediss://|rejectUnauthorized\s*:\s*true|\bssl\b\s*,|dialectOptions\s*:\s*\{[^}]*ssl", re.I)
_TLS_OFF = re.compile(r"rejectUnauthorized\s*:\s*false|\bssl\s*:\s*false|tlsAllowInvalidCertificates\s*:\s*true|"
                      r"sslmode=(disable|allow|prefer)|tlsInsecure\s*:\s*true", re.I)


def _db_source(m: sj.Module, name: str, callee: str) -> str | None:
    root = callee.split(".")[0]
    binding = m.imports().get(root) or m.imports().get(name)
    if binding is None:
        return None
    for spec in _DB_CTOR.get(name, ()):
        if spec in binding.source:
            return binding.source
    if root != name and any(spec in binding.source for spec in _DB_CTOR.get(name, ())):
        return binding.source
    return None


def _expand(m: sj.Module, node: Node | None, depth: int = 0) -> str:
    """Text of an options expression with const identifiers and local helper returns inlined (bounded)."""
    node = sj.strip(node)
    if node is None or depth > 3:
        return ""
    text = m.text(node)
    extra = []
    for child in sj.walk(node):
        if child.type in ("identifier", "shorthand_property_identifier"):
            binding = m.resolve_name(m.text(child), child)
            if binding is not None and binding.kind == "decl" and binding.node is not None:
                extra.append(_expand(m, binding.node, depth + 1))
            elif binding is not None and binding.kind == "import":
                other = m.project.import_module(m, binding.source)
                if other is not None:
                    found = other._declared_in(other.root, binding.imported, other.root)
                    if found is not None and found.node is not None:
                        extra.append(_expand(other, found.node, depth + 1))
                    fn = other.top_function(binding.imported)
                    if fn is not None:
                        extra.append(other.text(fn))
        if child.type == "call_expression":
            resolved = m.resolve_function(m.callee(child))
            if resolved is not None:
                extra.append(resolved[0].text(resolved[1]))
    return text + " " + " ".join(extra)


_DEV_COND = re.compile(r"===?\s*['\"](development|dev|test|local)['\"]|['\"](development|dev|test|local)['\"]\s*===?|"
                       r"!==?\s*['\"]production['\"]|['\"]production['\"]\s*!==?|(?<!!)\bisDev\w*|\bIS_DEV\b|__DEV__|import\.meta\.env\.DEV")
_PROD_COND = re.compile(r"===?\s*['\"]production['\"]|['\"]production['\"]\s*===?|(?<!!)\bisProd\w*|!\s*isDev\w*|import\.meta\.env\.PROD")


def _within(node: Node, outer: Node | None) -> bool:
    return outer is not None and outer.start_byte <= node.start_byte and node.end_byte <= outer.end_byte


def _dev_only(m: sj.Module, node: Node, fn: Node) -> bool:
    """The node is only reached on a development/test branch inside fn."""
    for parent in _ancestors(node):
        if parent == fn:
            break
        if parent.type in ("if_statement", "ternary_expression"):
            condition = m.text(parent.child_by_field_name("condition"))
            if _within(node, parent.child_by_field_name("consequence")) and _DEV_COND.search(condition) or \
                    _within(node, parent.child_by_field_name("alternative")) and _PROD_COND.search(condition):
                return True
    return False


def _cjs_export(m: sj.Module, callee: Node) -> tuple[sj.Module, Node] | None:
    """A function exported through CommonJS (`module.exports = fn`, `exports.name = fn`) by a required module."""
    callee = sj.strip(callee)
    if callee is None or callee.type != "identifier":
        return None
    binding = m.resolve(callee)
    if binding is None:
        return None
    source, imported = binding.source, binding.imported
    if binding.kind == "decl" and binding.node is not None and binding.node.type == "call_expression" and \
            m.callee_text(binding.node) == "require" and m.args(binding.node):
        spec = sj.strip(m.args(binding.node)[0])
        if spec is None or spec.type != "string":
            return None
        source, imported = m.text(spec).strip("'\"`"), (binding.path[0] if binding.path else "*")
    elif binding.kind != "import":
        return None
    other = m.project.import_module(m, source)
    if other is None:
        return None
    wanted = imported if imported not in ("*", "default") else None
    if wanted and re.search(rf"\bmodule\.exports\s*=\s*\{{[^}}]*\b{re.escape(wanted)}\b", other.text(other.root)):
        fn = other.top_function(wanted)
        if fn is not None:
            return other, fn
    for node in other.nodes("assignment_expression"):
        target = other.text(node.child_by_field_name("left"))
        value = sj.strip(node.child_by_field_name("right"))
        if value is None:
            continue
        if (wanted and target in (f"module.exports.{wanted}", f"exports.{wanted}")) or (not wanted and target == "module.exports"):
            if value.type in sj.FUNCTIONS:
                return other, value
            if value.type == "identifier":
                fn = other.top_function(other.text(value))
                if fn is not None:
                    return other, fn
    return None


def _helper_tls(m: sj.Module, args: list[Node]) -> tuple[str, str] | None:
    """('off'|'on', helper) when the ssl/tls option is computed by a helper whose returned options we can read."""
    for arg in args:
        obj = sj.strip(arg)
        if obj is None or obj.type != "object":
            continue
        for pair in obj.named_children:
            if pair.type != "pair" or _pair_key(m, pair) not in ("ssl", "tls"):
                continue
            value = sj.strip(pair.child_by_field_name("value"))
            if value is None or value.type != "call_expression":
                continue
            resolved = m.resolve_function(m.callee(value)) or _cjs_export(m, m.callee(value))
            if resolved is None:
                continue
            other, fn = resolved
            name = other.function_name(fn) or m.callee_text(value)
            insecure = [p for p in sj.walk(fn) if p.type == "pair" and _pair_key(other, p) == "rejectUnauthorized" and
                        other.text(p.child_by_field_name("value")).strip() == "false"]
            if any(not _dev_only(other, p, fn) for p in insecure):
                return "off", name
            if re.search(r"rejectUnauthorized\s*:\s*true|\bca\s*:", other.text(fn)):
                return "on", name
    return None


@js
def db_tls(ctx: Ctx, m: sj.Module) -> None:
    if m.dev_path() or _TOOLING_PATH.search(m.name):
        return  # standalone tooling / docs scripts, not the application's database setup
    for node in m.nodes("call_expression", "new_expression"):
        if node.type == "new_expression":
            callee = m.text(node.child_by_field_name("constructor"))
            args_node = node.child_by_field_name("arguments")
            args = [a for a in args_node.named_children] if args_node is not None else []
        else:
            callee = m.callee_text(node)
            args = m.args(node)
        name = callee.split(".")[-1]
        if name not in _DB_CTOR:
            continue
        source = _db_source(m, name, callee)
        if source is None:
            continue
        helper = _helper_tls(m, args)
        if helper is not None:
            if helper[0] == "off":
                ctx.hit("leas-db-client-without-tls", m, node, "env:database-url",
                        f"db-client:{source}:ssl-helper:{helper[1][:30]}:rejectUnauthorized-false", origin="operator")
            continue
        options = " ".join(_expand(m, a) for a in args)
        if re.search(r"localhost|127\.0\.0\.1|:memory:|sqlite|file:", options) and not re.search(r"process\.env", options):
            continue
        if _TLS_OFF.search(options):
            off = _TLS_OFF.search(options).group(0)
            if not is_dev_condition(options) and not _dev_gated(m, node):
                ctx.hit("leas-db-client-without-tls", m, node, "env:database-url", f"db-client:{source}:{off[:30]}", origin="operator")
            continue
        if _TLS_ON.search(options):
            continue
        ctx.hit("leas-db-client-without-tls", m, node, "env:database-url", f"db-client:{source}:no-tls-option", origin="operator")
    _knex_config(ctx, m)


_SQL_CLIENT = re.compile(r"(pg|postgres|postgresql|pg-native|mysql|mysql2|mssql|tedious|oracledb|cockroachdb)")


def _knex_config(ctx: Ctx, m: sj.Module) -> None:
    """A knexfile-style config object ({client: 'pg', connection: {...}}) whose connection turns TLS off."""
    for obj in m.nodes("object"):
        pairs = {(_pair_key(m, p)): p for p in obj.named_children if p.type == "pair"}
        client, connection = pairs.get("client"), pairs.get("connection")
        if client is None or connection is None:
            continue
        kind = sj.string_value(m, client.child_by_field_name("value")) or ""
        if not _SQL_CLIENT.fullmatch(kind):
            continue
        holder = obj.parent.parent if obj.parent is not None and obj.parent.type == "arguments" else None
        if holder is not None and holder.type in ("call_expression", "new_expression") and \
                (m.callee_text(holder) if holder.type == "call_expression" else "").split(".")[-1] in _DB_CTOR:
            continue  # reported by the client-constructor check
        env_pair = obj.parent if obj.parent is not None and obj.parent.type == "pair" else None
        if env_pair is not None and re.search(r"dev|test|local|ci\b", _pair_key(m, env_pair), re.I):
            continue
        options = _expand(m, connection.child_by_field_name("value"))
        off = _TLS_OFF.search(options)
        if off is None or is_dev_condition(options) or _dev_gated(m, obj):
            continue
        ctx.hit("leas-db-client-without-tls", m, connection, "env:database-url", f"db-client:{kind}:{off.group(0)[:30]}",
                origin="operator")


# ---- PG8 privilege errors swallowed (JS/TS) --------------------------------------------------------

_PRIV_SQL = re.compile(r"\b(GRANT|REVOKE|ALTER\s+DEFAULT\s+PRIVILEGES|CREATE\s+(ROLE|USER)|ALTER\s+(ROLE|USER)|"
                       r"ENABLE\s+ROW\s+LEVEL\s+SECURITY|CREATE\s+POLICY|OWNER\s+TO)\b", re.I)
_RETHROW = re.compile(r"\bthrow\b|process\.exit\(\s*[1-9]|reject\(|\bfail\w*\(", re.I)
_SQL_PRIVS = r"(SELECT|INSERT|UPDATE|DELETE|ALL|USAGE|EXECUTE|REFERENCES|TRIGGER|CREATE|CONNECT|TEMP\w*|TRUNCATE|MAINTAIN)"
# privilege statements with SQL structure, so UI/audit wording ("grant editor to member", "owner to ...") does not count
_PRIV_STMT = re.compile(
    rf"\bGRANT\s+{_SQL_PRIVS}\b[^;`'\"]*?\b(ON|TO)\s|\bREVOKE\s+(GRANT\s+OPTION\s+FOR\s+)?{_SQL_PRIVS}\b[^;`'\"]*?\b(ON|FROM)\s|"
    r"\bALTER\s+DEFAULT\s+PRIVILEGES\b|\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b|\bCREATE\s+POLICY\s+[\"\w]|"
    r"\bALTER\s+\w+(\s+\w+)?\s+[\w.\"]+\s+OWNER\s+TO\s|"
    r"(?-i:\bGRANT\s+[\w\"]+\s+TO\s|\bREVOKE\s+[\w\"]+\s+FROM\s|\b(CREATE|ALTER|DROP)\s+(ROLE|USER)\s+[\"\w]|\bSET\s+ROLE\s+[\"\w]|"
    r"\bOWNER\s+TO\s+[\"\w])", re.I)


def swallowing_do_blocks(data: str) -> list[int]:
    """Offsets of PL/pgSQL DO-block exception handlers that silence errors around privilege statements."""
    offsets = []
    for block in re.finditer(r"\bDO\s+(\$\w*\$)(.*?)\1", data, re.S | re.I):
        body = block.group(2)
        if not _PRIV_SQL.search(body):
            continue
        handler = re.search(r"\bEXCEPTION\b(.*?)\bEND\b", body, re.S | re.I)
        if handler is None:
            continue
        handler_text = handler.group(1)
        if re.search(r"\bRAISE\s+(EXCEPTION|SQLSTATE)|\bRAISE\s*;", handler_text, re.I):
            continue
        if re.search(r"WHEN\s+(OTHERS|insufficient_privilege|undefined_object|duplicate_object|\w+)\s+THEN\s+(NULL|RAISE\s+(NOTICE|WARNING|INFO|LOG|DEBUG))",
                     handler_text, re.I):
            if re.fullmatch(r"\s*WHEN\s+duplicate_object\s+THEN\s+NULL\s*;?\s*", handler_text, re.I) and not re.search(
                    r"\b(GRANT|REVOKE)\b", body, re.I):
                continue  # idempotent CREATE ROLE guard only
            offsets.append(block.start(2) + handler.start())
    return offsets


def _swallowing_catch(m: sj.Module, node: Node) -> Node | None:
    for parent in _ancestors(node):
        if parent.type == "try_statement":
            body = parent.child_by_field_name("body")
            if body is not None and body.start_byte <= node.start_byte < body.end_byte:
                handler = parent.child_by_field_name("handler")
                if handler is not None and not _RETHROW.search(m.text(handler)):
                    return handler
                return None
        if parent.type == "call_expression" and m.callee_name(parent) == "catch":
            args = m.args(parent)
            if args and not _RETHROW.search(m.text(args[0])):
                return parent
        if parent.type in ("function_declaration", "method_definition") and parent != node:
            break
    return None


@js
def privilege_swallow(ctx: Ctx, m: sj.Module) -> None:
    runners: set[str] = set()
    for node in _strings(m):
        if swallowing_do_blocks(m.text(node)):
            ctx.hit("leas-migration-swallows-privilege-errors", m, node, "literal:privilege-sql", "sql:exception-swallowed",
                    origin="operator")
            continue
        variants = [m.text(node)] + sj.string_variants(m, node)
        if not any(_PRIV_STMT.search(v) for v in variants):
            continue
        handler = _swallowing_catch(m, node)
        if handler is not None:
            ctx.hit("leas-migration-swallows-privilege-errors", m, node, "literal:privilege-sql", "catch:swallowed", origin="operator")
            continue
        holder = node.parent
        if holder is not None and holder.type == "variable_declarator" and holder.child_by_field_name("value") == node and \
                holder.child_by_field_name("name").type == "identifier":
            # SQL held in a variable and executed inside a swallowing try elsewhere
            held = m.text(holder.child_by_field_name("name"))
            use = next((ident for ident in m.nodes("identifier") if m.text(ident) == held and ident.parent != holder and
                        (b := m.resolve(ident)) is not None and b.node == node and _swallowing_catch(m, ident) is not None), None)
            if use is not None:
                ctx.hit("leas-migration-swallows-privilege-errors", m, use, "literal:privilege-sql", "catch:swallowed",
                        origin="operator")
                continue
        for call in [p for p in _ancestors(node) if p.type == "call_expression"][:2]:
            resolved = m.resolve_function(m.callee(call))
            if resolved is not None:
                other, fn = resolved
                if re.search(r"catch", other.text(fn)) and _swallows_in(other, fn):
                    ctx.hit("leas-migration-swallows-privilege-errors", m, node, "literal:privilege-sql",
                            f"helper:{other.function_name(fn)}-swallows", origin="operator")
                    break
        # SQL arrays iterated by a swallowing loop
        array = next((p for p in _ancestors(node) if p.type == "array"), None)
        holder = array.parent if array is not None else None
        if holder is not None and holder.type == "variable_declarator":
            runners.add(m.text(holder.child_by_field_name("name")))
    for name in runners:
        for ident in m.nodes("identifier"):
            if m.text(ident) != name or ident.parent is None or ident.parent.type == "variable_declarator":
                continue
            fn = m.enclosing_function(ident)
            scope = ident.parent
            while scope is not None and scope.type not in ("for_in_statement", "for_statement", "call_expression"):
                scope = scope.parent
            if scope is None:
                continue
            inner_try = next((t for t in sj.walk(scope) if t.type == "try_statement"), None)
            inner_catch = next((c for c in sj.walk(scope) if c.type == "call_expression" and m.callee_name(c) == "catch"), None)
            handler = inner_try.child_by_field_name("handler") if inner_try is not None else None
            if handler is not None and not _RETHROW.search(m.text(handler)) or inner_catch is not None and not _RETHROW.search(
                    m.text(m.args(inner_catch)[0]) if m.args(inner_catch) else "throw"):
                ctx.hit("leas-migration-swallows-privilege-errors", m, ident, "literal:privilege-sql", "loop-catch:swallowed",
                        origin="operator")
                break
            resolved = next((m.resolve_function(m.callee(c)) for c in sj.walk(scope) if c.type == "call_expression"
                             and m.resolve_function(m.callee(c)) is not None), None)
            if resolved is not None and _swallows_in(*resolved):
                ctx.hit("leas-migration-swallows-privilege-errors", m, ident, "literal:privilege-sql",
                        f"helper:{resolved[0].function_name(resolved[1])}-swallows", origin="operator")
                break


def _swallows_in(m: sj.Module, fn: Node) -> bool:
    for node in sj.walk(fn):
        if node.type == "catch_clause" and not _RETHROW.search(m.text(node)):
            return True
        if node.type == "call_expression" and m.callee_name(node) == "catch" and m.args(node) and not _RETHROW.search(
                m.text(m.args(node)[0])):
            return True
    return False


# ---- PG13 overrideAccess with a user in scope ---------------------------------------------------------

_USER_SCOPE = re.compile(r"\breq\.user\b|\brequest\.user\b|\bsession\b|\bcurrentUser\b|\buser\s*[:=,)]|\buser\?*\.|"
                         r"args\.req|\{\s*req\b|\breq\s*[,)}]|getSession|auth\(\)|getUser|context\.user|ctx\.user")


@js
def override_access(ctx: Ctx, m: sj.Module) -> None:
    for pair in m.nodes("pair"):
        if _pair_key(m, pair) != "overrideAccess" or m.text(pair.child_by_field_name("value")).strip() != "true":
            continue
        if m.operator_path():
            continue
        scope = scope_text(m, pair)
        context = scope + "\n" + callers_text(ctx, m, pair, 2)
        if not _USER_SCOPE.search(context):
            continue
        if _override_scoped(m, pair):
            continue
        ctx.hit("leas-override-access-with-user", m, pair, "session:user", "data-api:overrideAccess")


# identity fields of the acting user / session principal
_USER_IDENTITY = re.compile(
    r"\b(?:user|currentUser|authUser|sessionUser|viewer|principal|me|session(?:\??\.user)?)\??\."
    r"(?:id|_id|sub|email|\w*(?:Id|ID)|(?:tenant|vendor|owner|organi[sz]ation|org|team|workspace|company|shop|store|"
    r"account|merchant|seller|customer)\w*)\b")
# system bookkeeping collections; generic words (events, jobs, tasks, ...) only count as a suffix (`email-events`)
_BOOKKEEPING = re.compile(r"(?:^|[-_./]|(?<=[a-z])(?=[A-Z]))(?i:logs?|audits?|audit-?logs?|outbox|queues?|metrics|telemetry)$|"
                          r"(?:[-_./]|(?<=[a-z])(?=[A-Z]))(?i:events?|jobs?|tasks?|histor(?:y|ies)|deliver(?:y|ies)|attempts?)$")
_WRITE_OPS = {"create", "update", "updateByID", "updateMany", "upsert", "updateOne", "updateGlobal"}
_DENY = re.compile(r"\b(?:return|throw)\b|forbidden|unauthori[sz]ed|notFound|\b40[134]\b", re.I)


def _override_scoped(m: sj.Module, pair: Node) -> bool:
    """The overridden call is scoped to the acting user, or is system bookkeeping rather than user-owned data."""
    options = pair.parent
    call = options.parent.parent if options is not None and options.parent is not None and \
        options.parent.type == "arguments" else None
    if options is None or options.type != "object" or call is None or call.type != "call_expression":
        return False
    pairs = {_pair_key(m, p): p.child_by_field_name("value") for p in options.named_children if p.type == "pair"}
    # (b) the query itself is keyed by the current user's identity; an explicit non-zero `depth` still populates
    # related documents with access control off, so that stays reported
    depth = m.text(pairs["depth"]).strip() if "depth" in pairs else "0"
    for key in ("where", "id"):
        if key in pairs and depth == "0" and _USER_IDENTITY.search(_expand(m, pairs[key])):
            return True
    # (c) a write to a system log/audit/event/queue collection
    collection = sj.literal_string(m, pairs["collection"]) if "collection" in pairs else None
    if collection and m.callee_name(call) in _WRITE_OPS and _BOOKKEEPING.search(collection):
        return True
    # (a) an explicit ownership comparison in the same function guards the overridden call
    fn = m.enclosing_function(pair)
    if fn is None:
        return False
    result_names: set[str] = set()
    holder = call.parent
    while holder is not None and holder.type in ("await_expression", "parenthesized_expression", "as_expression",
                                                 "non_null_expression"):
        holder = holder.parent
    if holder is not None and holder.type == "variable_declarator":
        name = holder.child_by_field_name("name")
        if name is not None:
            result_names.add(m.text(name))
    for decl in sorted((d for d in sj.walk(fn) if d.type == "variable_declarator"), key=lambda d: d.start_byte):
        value, name = decl.child_by_field_name("value"), decl.child_by_field_name("name")
        if value is not None and name is not None and decl.start_byte > call.end_byte and \
                any(re.search(rf"\b{re.escape(r)}\b", m.text(value)) for r in result_names):
            result_names.add(m.text(name))
    for stmt in sj.walk(fn):
        if stmt.type != "if_statement":
            continue
        cond = stmt.child_by_field_name("condition")
        cons = stmt.child_by_field_name("consequence")
        if cond is None or cons is None:
            continue
        compares = [b for b in sj.walk(cond) if b.type == "binary_expression" and
                    m.text(b.child_by_field_name("operator")) in ("!==", "!=", "===", "==")]
        for cmp in compares:
            op = m.text(cmp.child_by_field_name("operator"))
            sides = [m.text(cmp.child_by_field_name(f)) for f in ("left", "right")]
            if sum(bool(_USER_IDENTITY.search(s)) for s in sides) != 1:
                continue
            if op in ("!==", "!=") and _DENY.search(m.text(cons)) and (
                    stmt.end_byte <= call.start_byte or
                    any(re.search(rf"\b{re.escape(r)}\b", m.text(cond)) for r in result_names)):
                return True
            if op in ("===", "==") and cons.start_byte <= call.start_byte < cons.end_byte:
                return True
    return False
