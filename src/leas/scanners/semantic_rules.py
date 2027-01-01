"""Project-wide semantic detectors for authentication, session, configuration and data-layer bug classes.

Each detector is generic: it matches code shapes and value flows, never project-specific names or
paths. Every hit names its source (where the value or decision comes from), its sink (where it is
used) and the input origin of the location (public, authenticated, admin, operator or dev).
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator

from tree_sitter import Node

from ..models import FindingSeverity
from . import semantic_js as sj
from .semgrep import Rule

H = FindingSeverity.HIGH
M = FindingSeverity.MEDIUM
L = FindingSeverity.LOW
C = FindingSeverity.CRITICAL


def _r(severity: FindingSeverity, title: str, cwe: tuple[int, ...], remediation: str) -> Rule:
    return Rule(severity=severity, title=title, cwe=cwe, remediation=remediation)


# rule id -> (bug class, metadata)
RULES: dict[str, tuple[str, Rule]] = {
    "leas-identity-link-unverified-email": ("A1", _r(H, "Federated identity is linked by email without a strict email_verified check", (287, 290), "Link accounts only when the identity provider asserts email_verified === true, or link by issuer and subject.")),
    "leas-idtoken-revocation-unchecked": ("A1", _r(M, "ID token or session cookie verified without a revocation check", (613,), "Pass checkRevoked=true when verifying identity-provider tokens used for sign-in.")),
    "leas-security-state-unsigned-cookie": ("A4", _r(H, "Security state is read from an unsigned client cookie", (565, 602), "Keep OTP codes, attempt counters, expiry and MFA state server-side, or sign and verify the cookie.")),
    "leas-one-time-token-lifecycle": ("A5", _r(H, "One-time token is not consumed atomically or has no expiry", (367, 613), "Consume tokens with a single conditional update/delete that checks unused and unexpired, and store an expiry.")),
    "leas-token-logged": ("A5", _r(M, "Secret token value written to logs", (532,), "Never log tokens or token prefixes; log an opaque identifier instead.")),
    "leas-client-ip-spoofable-header": ("A6", _r(H, "Client IP taken from a spoofable request header", (290, 348), "Derive the client IP from the socket or the rightmost untrusted hop behind a configured trusted proxy.")),
    "leas-rate-limit-bypass": ("A7", _r(H, "Rate limit can be bypassed or never counts", (307, 770), "Keep limiter state server-side, count every failure, and cap page-size inputs.")),
    "leas-csp-unsafe-inline": ("A8", _r(M, "Content-Security-Policy allows 'unsafe-inline' scripts without a nonce or hash", (1021, 79), "Use a per-request nonce or hashes with 'strict-dynamic' for script-src on every route.")),
    "leas-unanchored-path-matcher": ("A8", _r(M, "Path matcher exclusion or public-path regex is not anchored", (185, 697), "Terminate each excluded segment with '/' or '$' and anchor path regexes with '^'.")),
    "leas-html-email-injection": ("A9", _r(H, "User input interpolated into HTML email without escaping", (79, 80), "HTML-escape every interpolated value in email templates; do not rely on stripping <script> tags.")),
    "leas-crypto-failure-mode": ("A10", _r(H, "Decryption fails open or authenticated encryption is not pinned", (354, 636), "Throw on decryption failure, and pin the GCM authentication tag length.")),
    "leas-hardcoded-fallback-secret": ("A10", _r(H, "Secret falls back to a hardcoded value when the environment variable is missing", (798, 1188), "Fail at startup when the secret is not configured.")),
    "leas-session-revocation-gap": ("A11", _r(M, "Session is not revoked on logout or password change, or refresh has no absolute lifetime", (613,), "Revoke server-side sessions and refresh tokens on logout and credential change; cap total session lifetime.")),
    "leas-cors-localhost-production": ("A11", _r(M, "Localhost origin trusted outside development", (942, 346), "Only allow localhost origins when NODE_ENV is development.")),
    "leas-inverted-role-hierarchy": ("A12", _r(H, "Role hierarchy lets a lower role inherit a higher role", (269,), "Make each role inherit only roles below it, and compare ranks in the right direction.")),
    "leas-privileged-route-authn-only": ("A14", _r(H, "Privileged route checks only that the caller is logged in", (285, 862), "Check the caller's role or permission before serving privileged routes.")),
    "leas-tenant-filter-fail-open": ("A15", _r(H, "Tenant filter is dropped when the tenant id is missing", (639, 284), "Reject the request when the tenant id is missing instead of omitting the filter.")),
    "leas-hardcoded-credential": ("A16", _r(C, "Hardcoded credential", (798,), "Move credentials to a secret store or environment variable and rotate them.")),
    "leas-truthy-security-env-flag": ("A16", _r(M, "Security switch enabled by any non-empty environment value", (1188, 697), "Compare security switches to an explicit value and refuse them in production.")),
    "leas-ungated-debug-route": ("A16", _r(M, "Debug, demo or test route is reachable without a production gate", (489,), "Return notFound or 404 in production for debug, demo and test routes.")),
    "leas-build-errors-ignored": ("A16", _r(L, "Build ignores type or lint errors", (1127,), "Do not set ignoreBuildErrors or ignoreDuringBuilds for production builds.")),
    "leas-feature-flag-write-access": ("A17", _r(H, "Feature flag alone grants write access", (284, 1188), "Combine feature flags with an authorization check; never allow writes by flag alone.")),
    "leas-graphql-no-query-limits": ("V3", _r(M, "GraphQL endpoint without depth, complexity, alias or batch limits", (400, 770), "Configure depth, complexity and alias/batch limits or disable GraphQL.")),
    "leas-jwt-decode-without-verify": ("V6", _r(H, "JWT claims used after decoding without signature verification", (345, 347), "Verify the token signature before using any claim.")),
    "leas-cache-public-authenticated": ("V8b", _r(M, "Authenticated response marked as publicly cacheable", (524, 525), "Use Cache-Control: private, no-store for responses that depend on the caller.")),
    "leas-display-name-control-chars": ("V9", _r(L, "Display name accepts bidi or control characters", (176, 451), "Reject Unicode control and bidi-override characters in display names.")),
    "leas-insecure-random-security": ("V12", _r(H, "Math.random used for a security value", (330, 338), "Use crypto.randomBytes, randomUUID, randomInt or getRandomValues.")),
    "leas-account-enumeration": ("V13", _r(M, "Response reveals whether an account exists", (204,), "Return the same response and timing for existing and unknown accounts.")),
    "leas-secret-nonconstant-compare": ("V13", _r(M, "Secret compared with a non-constant-time operator", (208,), "Compare secrets with timingSafeEqual / hmac.compare_digest.")),
    "leas-prototype-pollution-merge": ("V15", _r(H, "Recursive merge or path assignment without a prototype key guard", (1321,), "Skip __proto__, constructor and prototype keys or use null-prototype objects.")),
    "leas-svg-without-sandbox": ("V17", _r(M, "SVG or user file served inline without a sandbox CSP", (79,), "Serve user SVG with Content-Security-Policy: sandbox or as an attachment.")),
    "leas-db-client-without-tls": ("PG7", _r(M, "Database client without verified TLS", (319, 295), "Enable TLS with certificate verification for database connections outside development.")),
    "leas-migration-swallows-privilege-errors": ("PG8", _r(M, "Privilege change errors are swallowed", (390, 755), "Let GRANT/REVOKE/role errors fail the migration.")),
    "leas-override-access-with-user": ("PG13", _r(H, "Access control overridden in code that has a user", (285, 863), "Pass the user and overrideAccess: false when acting on behalf of a user.")),
    "leas-python-key-compare": ("PG13", _r(M, "Key or secret compared with == or != in Python", (208,), "Compare keys with hmac.compare_digest.")),
    "leas-backup-script-exposure": ("PG11", _r(H, "Backup script exposes secrets or uploads unencrypted", (312, 214), "Exclude .env and keys, encrypt before upload, and pass DB credentials via files or environment.")),
}

CLASS_OF = {rule: cls for rule, (cls, _) in RULES.items()}
catalog = {rule: meta for rule, (_, meta) in RULES.items()}


@dataclass(frozen=True)
class Hit:
    rule: str
    path: str
    line: int
    column: int
    source: str
    sink: str
    origin: str

    @property
    def cls(self) -> str:
        return CLASS_OF[self.rule]


class Ctx:
    def __init__(self, project: sj.Project):
        self.project = project
        self._prov: dict[str, sj.Provenance] = {}
        self.hits: list[Hit] = []

    def prov(self, m: sj.Module) -> sj.Provenance:
        if m.name not in self._prov:
            self._prov[m.name] = sj.Provenance(m)
        return self._prov[m.name]

    def hit(self, rule: str, m: sj.Module, node: Node, source: str, sink: str,
            labels: frozenset[str] = frozenset(), origin: str | None = None) -> None:
        line, column = m.position(node)
        self.hits.append(Hit(rule, m.name, line, column, sj.safe_label(source), sj.safe_label(sink),
                             origin or m.origin(node, labels)))

    def text_hit(self, rule: str, name: str, line: int, column: int, source: str, sink: str, origin: str) -> None:
        self.hits.append(Hit(rule, name, line, column, sj.safe_label(source), sj.safe_label(sink), origin))


JsDetector = Callable[[Ctx, sj.Module], None]
TextDetector = Callable[[Ctx, str, str], None]
JS_DETECTORS: list[JsDetector] = []
TEXT_DETECTORS: list[tuple[re.Pattern[str], TextDetector]] = []


def js(function: JsDetector) -> JsDetector:
    JS_DETECTORS.append(function)
    return function


def text(pattern: str) -> Callable[[TextDetector], TextDetector]:
    def register(function: TextDetector) -> TextDetector:
        TEXT_DETECTORS.append((re.compile(pattern, re.I), function))
        return function
    return register


# ---- shared helpers ----------------------------------------------------------------

TEST_PATH = re.compile(r"(^|/)(__tests__|__mocks__|tests?|e2e|cypress|fixtures?|stories)(/|$)|\.(test|spec|stories)\.\w+$", re.I)


def fn_text(m: sj.Module, node: Node) -> str:
    fn = m.enclosing_function(node)
    return m.text(fn) if fn is not None else m.text(m.root)


def scope_text(m: sj.Module, node: Node) -> str:
    """Text of the outermost enclosing function (the handler or service method)."""
    outer = m.outer_functions(node)
    return m.text(outer[-1]) if outer else m.text(m.root)


def callers_text(ctx: Ctx, m: sj.Module, node: Node, depth: int = 2) -> str:
    """Text of functions (same file or importing files) that call the function enclosing node."""
    result: list[str] = []
    frontier = [(m, m.enclosing_function(node))]
    seen: set[tuple[str, int]] = set()
    for _ in range(depth):
        nxt = []
        for module, fn in frontier:
            if fn is None:
                continue
            for caller_module, call in module.callers(fn):
                outer = caller_module.outer_functions(call)
                target = outer[-1] if outer else caller_module.root
                ident = (caller_module.name, target.start_byte)
                if ident in seen:
                    continue
                seen.add(ident)
                result.append(caller_module.text(target))
                nxt.append((caller_module, caller_module.enclosing_function(call)))
        frontier = nxt
    return "\n".join(result)


def member_chain(m: sj.Module, node: Node) -> str:
    return re.sub(r"\s+", "", m.text(node))


def is_dev_condition(text_: str) -> bool:
    return bool(re.search(
        r"NODE_ENV\s*[!=]==?\s*['\"](development|dev|test)['\"]|['\"](development|dev|test)['\"]\s*[!=]==?\s*\S*NODE_ENV|"
        r"\bisDev(elopment)?\b|\bIS_DEV\b|\bdev(Mode)?\b\s*[?&|]|import\.meta\.env\.DEV|__DEV__|NODE_ENV\s*!==?\s*['\"]production['\"]|"
        r"\bisProd(uction)?\b|NODE_ENV\s*===?\s*['\"]production['\"]",
        text_,
    ))


PARSE_FAILURE = "class detectors could not parse the file"


def wants(name: str) -> bool:
    """Whether any class detector inspects this file."""
    lower = name.lower()
    if TEST_PATH.search(name):
        return False
    return lower.endswith(sj.JS_SUFFIXES) or any(pattern.search(lower) for pattern, _ in _text_detectors())


def _text_detectors() -> list[tuple[re.Pattern[str], TextDetector]]:
    from . import (  # noqa: F401
        semantic_rules_auth, semantic_rules_config, semantic_rules_data, semantic_rules_text, semantic_rules_web,
    )
    return TEXT_DETECTORS


def analyze(names: Iterable[str], loader: Callable[[str], bytes | None], deadline: float | None = None
            ) -> tuple[list[Hit], dict[str, str]]:
    # Import detector modules for their registration side effects.
    from . import (  # noqa: F401
        semantic_rules_auth, semantic_rules_config, semantic_rules_data, semantic_rules_text, semantic_rules_web,
    )

    names = frozenset(names)
    project = sj.Project(frozenset(n for n in names if n.lower().endswith(sj.JS_SUFFIXES)), loader)
    ctx = Ctx(project)
    skipped: dict[str, str] = {}
    for name in sorted(names):
        if deadline is not None and time.monotonic() >= deadline:
            skipped[name] = "class detectors exceeded the scan time limit"
            continue
        if TEST_PATH.search(name):
            continue
        lower = name.lower()
        if lower.endswith(sj.JS_SUFFIXES):
            module = project.module(name)
            if module is None:
                skipped[name] = PARSE_FAILURE
                continue
            for detector in JS_DETECTORS:
                try:
                    detector(ctx, module)
                except RecursionError:
                    skipped[name] = f"class detector {detector.__name__} exceeded the recursion bound"
        for pattern, detector in TEXT_DETECTORS:
            if pattern.search(lower):
                data = loader(name)
                if data is None:
                    continue
                detector(ctx, name, data.decode("utf-8", "replace"))
    unique: dict[tuple[str, str, int, int], Hit] = {}
    for hit in ctx.hits:
        unique.setdefault((hit.rule, hit.path, hit.line, hit.column), hit)
    return sorted(unique.values(), key=lambda h: (h.path, h.line, h.column, h.rule)), skipped


def calls_named(m: sj.Module, pattern: re.Pattern[str], root: Node | None = None) -> Iterator[Node]:
    for call in m.calls():
        if root is not None and not (root.start_byte <= call.start_byte < root.end_byte):
            continue
        if pattern.search(m.callee_text(call)):
            yield call
