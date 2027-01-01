from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from leas.scanners.semantic_redirect import analyze, analyze_detailed


FIXTURES = Path(__file__).parent / "fixtures" / "open-redirect"


GENERAL_REDIRECTS = {"checked-one-prefix.js", "decoded.ts"}


@pytest.mark.parametrize(
    "path", [p for p in sorted(FIXTURES.glob("vulnerable/*")) if p.name not in GENERAL_REDIRECTS],
    ids=lambda p: p.name,
)
def test_vulnerable_fixtures(path):
    assert analyze(str(path), path.read_bytes())


@pytest.mark.parametrize(
    "path", [p for p in sorted(FIXTURES.glob("vulnerable/*")) if p.name in GENERAL_REDIRECTS],
    ids=lambda p: p.name,
)
def test_general_redirects_are_out_of_scope(path):
    assert analyze(str(path), path.read_bytes()) == []


@pytest.mark.parametrize("path", sorted(FIXTURES.glob("safe/*")), ids=lambda p: p.name)
def test_safe_fixtures(path):
    assert analyze(str(path), path.read_bytes()) == []


def scan(source, path="example.ts"):
    return analyze(path, source.encode())


@pytest.mark.parametrize("suffix", [".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"])
def test_supported_extensions(suffix):
    assert scan("function f(x) { return Response.redirect(new URL(x, 'https://test').pathname); }",
                "example" + suffix) == [(1, 24)]


@pytest.mark.parametrize("sink", [
    "Response.redirect(target)",
    "redirect(target)",
    "res.redirect(302, target)",
    "router.push(target)",
    "res.setHeader('Location', target)",
    "res.set('location', target)",
    "window.location.href = target",
    "location = target",
])
def test_redirect_sinks_and_aliases(sink):
    source = f"""function f(raw) {{
  const parsed = new URL(raw, 'https://test');
  const path = parsed.pathname + parsed.search + parsed.hash;
  const target = raw ? path : '/home';
  {sink};
}}"""
    assert scan(source) == [(5, 3)]


def test_post_normalization_guards_follow_aliases():
    source = r"""function f(raw) {
  const result = new URL(raw, 'https://test').pathname;
  const alias = result;
  if (alias.startsWith('//')) return;
  if (result.startsWith('/\\')) throw Error();
  return Response.redirect(alias);
}"""
    assert scan(source) == []


@pytest.mark.parametrize("guard", [
    r"target.startsWith('//')",
    r"target.startsWith('/\\')",
    r"target.startsWith('//') && target.startsWith('/\\')",
])
def test_incomplete_guards_do_not_suppress(guard):
    source = f"""function f(raw) {{
  const target = new URL(raw, 'https://test').pathname;
  if ({guard}) return '/';
  return Response.redirect(target);
}}"""
    assert scan(source) == [(4, 10)]


def test_guard_before_normalization_does_not_suppress():
    source = r"""function f(raw) {
  if (raw.startsWith('//') || raw.startsWith('/\\')) return '/';
  const result = new URL(raw, 'https://test').pathname;
  return Response.redirect(result);
}"""
    assert scan(source) == [(4, 10)]


def test_guard_in_helper_before_normalization_does_not_suppress():
    source = r"""function checked(raw) {
  if (raw.startsWith('//') || raw.startsWith('/\\')) return '/';
  return raw;
}
function f(raw) {
  return Response.redirect(new URL(checked(raw), 'https://test').pathname);
}"""
    assert scan(source) == [(6, 10)]


def test_distinct_inputs_and_helper_calls_do_not_share_guards():
    source = r"""function path(raw) { return new URL(raw, 'https://test').pathname; }
function f(a, b) {
  const first = path(a);
  const second = path(b);
  if (first.startsWith('//') || first.startsWith('/\\')) return '/';
  return Response.redirect(second);
}"""
    assert scan(source) == [(6, 10)]


def test_distinct_unknown_method_results_do_not_share_guards():
    source = r"""function f(source) {
  const first = new URL(source.get(), 'https://test').pathname;
  const second = new URL(source.get(), 'https://test').pathname;
  if (first.startsWith('//') || first.startsWith('/\\')) return '/';
  return Response.redirect(second);
}"""
    assert scan(source) == [(5, 10)]


@pytest.mark.parametrize("helper", [
    "const path = raw => new URL(raw, 'https://test').pathname;",
    "const path = (raw: string) => new URL(raw, 'https://test').pathname;",
    "const path = function(raw) { return new URL(raw, 'https://test').pathname; };",
])
def test_function_expression_helpers(helper):
    source = helper + "\nfunction f(raw) { return Response.redirect(path(raw)); }"
    assert scan(source) == [(2, 26)]


def test_throw_guard_in_helper():
    source = r"""function path(raw) {
  const result = new URL(raw, 'https://test').pathname;
  if (result.startsWith('//') || result.startsWith('/\\')) throw Error();
  return result;
}
function f(raw) { return Response.redirect(path(raw)); }"""
    assert scan(source) == []


def test_nonterminating_guard_does_not_suppress():
    source = r"""function f(raw) {
  const target = new URL(raw, 'https://test').pathname;
  if (target.startsWith('//') || target.startsWith('/\\')) log(target);
  return Response.redirect(target);
}"""
    assert scan(source) == [(4, 10)]


def test_guarded_component_then_concatenation_requires_new_guard():
    source = r"""function f(raw) {
  const path = new URL(raw, 'https://test').pathname;
  if (path.startsWith('//') || path.startsWith('/\\')) return '/';
  return Response.redirect(path + '/suffix');
}"""
    assert scan(source) == [(4, 10)]


def test_multiple_sinks_deduplicated_and_sorted():
    source = """function f(raw) {
  const path = new URL(raw, 'https://test').pathname;
  location.href = path;
  return Response.redirect(path);
}"""
    assert scan(source) == [(3, 3), (4, 10)]


def test_try_catch_helper_anonymous_async_handler_and_url_sink():
    source = """function path(raw, origin) {
  try {
    const url = new URL(raw, origin);
    return url.pathname + url.search + url.hash;
  } catch (error) {
    return '/';
  }
}
export const GET = wrapper(async (request: Request) => {
  const origin = 'https://test';
  const raw = new URL(request.url).searchParams.get('next');
  const first = path(raw, origin);
  const alias = first;
  const target = raw ? alias : '/home';
  return Response.redirect(new URL(target, origin));
});"""
    assert scan(source) == [(15, 10)]


@pytest.mark.parametrize("guard_in_helper", [True, False])
def test_guarded_try_catch_async_handler_is_quiet(guard_in_helper):
    helper_guard = r"if (result.startsWith('//') || result.startsWith('/\\')) return '/';"
    caller_guard = r"if (target.startsWith('//') || target.startsWith('/\\')) return '/';"
    source = f"""function path(raw, origin) {{
  try {{
    const url = new URL(raw, origin);
    const result = url.pathname + url.search + url.hash;
    {helper_guard if guard_in_helper else ''}
    return result;
  }} catch (error) {{ return '/'; }}
}}
export const GET = wrapper(async (request: Request) => {{
  const origin = 'https://test';
  const raw = new URL(request.url).searchParams.get('next');
  const alias = path(raw, origin);
  const target = raw ? alias : '/home';
  {'' if guard_in_helper else caller_guard}
  return Response.redirect(new URL(target, origin));
}});"""
    assert scan(source) == []


@pytest.mark.parametrize("sink", [
    "items.push(path)", "queue.push(path)", "items.replace(path)",
    "location.assign(path)", "location.replace(path)", "navigate(path)",
    "obj.set('other', path)",
])
def test_unrelated_methods_are_not_sinks(sink):
    source = f"""function f(raw, items, queue) {{
  const path = new URL(raw, 'https://test').pathname;
  {sink};
}}"""
    assert scan(source) == []


def test_router_alias_is_a_sink():
    source = """function f(raw, router) {
  const nav = router;
  const path = new URL(raw, 'https://test').pathname;
  nav.push(path);
}"""
    assert scan(source) == [(4, 3)]


def test_router_from_hook_and_alias_are_sinks():
    source = """function f(raw) {
  const router = useRouter();
  const nav = router;
  const path = new URL(raw, 'https://test').pathname;
  nav.push(path);
  router.push(path);
}"""
    assert scan(source) == [(5, 3), (6, 3)]


@pytest.mark.parametrize("destination", [
    "raw", "decodeURIComponent(raw)", "new URL(raw, 'https://test')",
    "new URL(raw, 'https://test').search",
    "new URL('/fixed', 'https://test').pathname + raw",
])
def test_unrelated_redirects_do_not_match(destination):
    assert scan(f"function f(raw) {{ return Response.redirect({destination}); }}") == []


@pytest.mark.parametrize("path,data", [
    ("test.ts", b"function {"),
    ("test.js", b"\xff"),
    ("test.txt", b"valid"),
])
def test_invalid_input_fails_loudly(path, data):
    with pytest.raises(ValueError):
        analyze(path, data)
    with pytest.raises(ValueError):
        analyze_detailed(path, data)


def detailed(source):
    return analyze_detailed("synthetic.ts", source.encode())


def test_detailed_result_is_immutable_and_compatible():
    source = """function f(raw) {
  const path = new URL(raw, 'https://test').pathname;
  return Response.redirect(path);
}"""
    result = detailed(source)
    assert result.findings == ((3, 10),)
    assert result.limitations == ()
    assert list(result.findings) == scan(source)
    with pytest.raises(FrozenInstanceError):
        result.findings = ()


def test_loop_is_reported_without_discarding_findings():
    source = """function f(raw, values) {
  const path = new URL(raw, 'https://test').pathname;
  for (const item of values) { log(item); }
  return Response.redirect(path);
}"""
    result = detailed(source)
    assert result.findings == ((4, 10),)
    assert [(lim.line, lim.column, lim.reason) for lim in result.limitations] == [(3, 3, "loop")]


def test_finally_is_reported_without_discarding_findings():
    source = """function f(raw) {
  const path = new URL(raw, 'https://test').pathname;
  try { return Response.redirect(path); }
  finally { cleanup(); }
}"""
    result = detailed(source)
    assert result.findings == ((3, 16),)
    assert any(lim.reason == "finally" and lim.line == 4 for lim in result.limitations)


def test_captured_path_in_callback_is_reported_as_limitation():
    source = """function f(raw) {
  const path = new URL(raw, 'https://test').pathname;
  wrapper(async () => Response.redirect(path));
}"""
    result = detailed(source)
    assert any(lim.reason == "captured-binding" and lim.line == 3 for lim in result.limitations)


def test_module_binding_capture_is_reported_as_limitation():
    source = """const origin = 'https://test';
function f(raw) {
  return Response.redirect(new URL(raw, origin).pathname);
}"""
    result = detailed(source)
    assert result.findings == ((3, 10),)
    assert any(lim.reason == "captured-binding" and lim.line == 2 for lim in result.limitations)


@pytest.mark.parametrize("snippet,reason", [
    ("const path = parsed[key];", "dynamic-property"),
    ("parsed.pathname = raw;", "property-mutation"),
    ("params.set('x', raw);", "possible-mutation"),
    ("const { pathname } = parsed;", "destructuring"),
    ("switch (raw) { case 'a': break; }", "unsupported-control-flow"),
])
def test_unsupported_flow_is_reported(snippet, reason):
    source = f"""function f(raw, key) {{
  const parsed = new URL(raw, 'https://test');
  {snippet}
  return Response.redirect(parsed.pathname);
}}"""
    result = detailed(source)
    assert result.findings == ((4, 10),)
    assert any(lim.reason == reason and lim.line == 3 for lim in result.limitations)


def test_dynamic_pathname_without_literal_still_reports_limitation():
    source = """function f(raw, key) {
  const parsed = new URL(raw, 'https://test');
  return Response.redirect(parsed[key]);
}"""
    result = detailed(source)
    assert result.findings == ()
    assert any(lim.reason == "dynamic-property" for lim in result.limitations)


@pytest.mark.parametrize("expression", ["external(path)", "path.replace('x', 'y')"])
def test_unknown_path_transform_reports_limitation(expression):
    source = f"""function f(raw) {{
  const path = new URL(raw, 'https://test').pathname;
  return Response.redirect({expression});
}}"""
    result = detailed(source)
    assert any(lim.reason == "unknown-call-flow" and lim.line == 3 for lim in result.limitations)


def test_path_stored_in_object_reports_limitation():
    source = """function f(raw) {
  const path = new URL(raw, 'https://test').pathname;
  const box = { path };
  return Response.redirect(box.path);
}"""
    result = detailed(source)
    assert any(lim.reason == "unsupported-expression-flow" and lim.line == 3
               for lim in result.limitations)


def test_sink_in_condition_is_reported_as_limitation():
    source = """function f(raw) {
  const path = new URL(raw, 'https://test').pathname;
  if (Response.redirect(path)) return;
}"""
    result = detailed(source)
    assert any(lim.reason == "condition-side-effect" and lim.line == 3
               for lim in result.limitations)


def test_function_alias_is_reported_as_limitation():
    source = """function path(raw) { return new URL(raw, 'https://test').pathname; }
const alias = path;
function f(raw) { return Response.redirect(alias(raw)); }"""
    result = detailed(source)
    assert any(lim.reason == "function-alias" and lim.line == 2 for lim in result.limitations)


def test_recursive_helper_is_reported_as_limitation():
    source = """function path(raw) {
  if (raw) return path(raw);
  return new URL(raw, 'https://test').pathname;
}
function f(raw) { return Response.redirect(path(raw)); }"""
    result = detailed(source)
    assert result.findings == ((5, 26),)
    assert any(lim.reason == "recursive-call" for lim in result.limitations)


def test_call_depth_limit_keeps_other_findings():
    helpers = "\n".join(f"function h{i}(raw) {{ return h{i + 1}(raw); }}" for i in range(34))
    source = f"""function f(raw) {{
  Response.redirect(new URL(raw, 'https://test').pathname);
  return h0(raw);
}}
{helpers}
function h34(raw) {{ return new URL(raw, 'https://test').pathname; }}"""
    result = detailed(source)
    assert result.findings == ((2, 3),)
    assert any(lim.reason == "analysis-limit" for lim in result.limitations)


def test_destructured_or_default_parameters_are_reported():
    source = """function f({raw}, fallback = raw) {
  return Response.redirect(new URL(fallback, 'https://test').pathname);
}"""
    result = detailed(source)
    assert result.findings == ((2, 10),)
    assert len([lim for lim in result.limitations if lim.reason == "unsupported-parameter"]) == 2


def test_default_parameter_capture_is_reported():
    source = """const fallback = new URL(input, 'https://test').pathname;
function f(path = fallback) { return Response.redirect(path); }"""
    result = detailed(source)
    assert {lim.reason for lim in result.limitations} >= {"unsupported-parameter", "captured-binding"}


def test_duplicate_helper_names_report_limitation_and_keep_findings():
    source = """function path(raw) { return new URL(raw, 'https://test').pathname; }
function path(raw) { return '/safe'; }
function f(raw) { return Response.redirect(path(raw)); }"""
    result = detailed(source)
    assert result.findings == ((3, 26),)
    assert any(lim.reason == "duplicate-function-name" and lim.line == 2
               for lim in result.limitations)


def test_irrelevant_loop_does_not_report_redirect_limitation():
    assert detailed("for (const item of values) { log(item); }").limitations == ()


@pytest.mark.parametrize("folder,filename", [
    ("safe", "fixed-origin.ts"), ("vulnerable", "before-normalization.ts"),
])
def test_existing_fixtures_have_no_spurious_limitations(folder, filename):
    path = FIXTURES / folder / filename
    result = analyze_detailed(str(path), path.read_bytes())
    assert result.limitations == ()
    assert bool(result.findings) == (folder == "vulnerable")


@pytest.mark.parametrize("method,args", [
    ("set", "'q', raw"), ("append", "'q', raw"), ("delete", "'q'"), ("sort", ""),
])
def test_local_url_query_only_mutation_is_not_a_limitation(method, args):
    source = f"""function f(raw) {{
  const parsed = new URL('/fixed', 'https://test');
  parsed.searchParams.{method}({args});
  return Response.redirect(parsed);
}}"""
    assert detailed(source).limitations == ()


@pytest.mark.parametrize("setup,mutation", [
    ("let parsed = new URL(raw, 'https://test'); parsed = other;", "parsed.searchParams.set('q', raw);"),
    ("const parsed = new URL(raw, 'https://test'); unknown(parsed);", "parsed.searchParams.set('q', raw);"),
    ("const parsed = new URL(raw, 'https://test'); parsed.searchParams = other;", "parsed.searchParams.set('q', raw);"),
    ("const parsed = other;", "parsed.searchParams.set('q', raw);"),
    ("const parsed = new URL(raw, 'https://test');", "parsed.searchParams.splice(0, 1);"),
])
def test_uncertain_url_mutation_still_reports_limitation(setup, mutation):
    source = f"""function f(raw, other) {{
  {setup}
  {mutation}
  return Response.redirect(new URL(raw, 'https://test').pathname);
}}"""
    result = detailed(source)
    assert result.findings == ((4, 10),)
    assert any(lim.reason == "possible-mutation" and lim.line == 3 for lim in result.limitations)


def test_shadowed_url_constructor_keeps_mutation_limitation():
    source = """function f(URL, raw) {
  const parsed = new URL(raw);
  parsed.searchParams.set('q', raw);
  return Response.redirect(new URL(raw).pathname);
}"""
    assert any(lim.reason == "possible-mutation" for lim in detailed(source).limitations)


def test_pathname_passed_to_query_mutator_keeps_flow_limitation():
    source = """function f(raw) {
  const path = new URL(raw, 'https://test').pathname;
  const target = new URL('/fixed', 'https://test');
  target.searchParams.set('q', path);
  return Response.redirect(target);
}"""
    result = detailed(source)
    assert any(lim.reason == "unknown-call-flow" for lim in result.limitations)


def test_known_framework_sink_import_alias_is_not_capture():
    source = """import { NextResponse as Reply } from 'next/server';
function f(raw) {
  return Reply.redirect(new URL(raw, 'https://test').pathname);
}"""
    result = detailed(source)
    assert result.findings == ((3, 10),)
    assert result.limitations == ()


def test_known_framework_redirect_function_alias_is_a_sink():
    source = """import { redirect as go } from 'next/navigation';
function f(raw) {
  return go(new URL(raw, 'https://test').pathname);
}"""
    result = detailed(source)
    assert result.findings == ((3, 10),)
    assert result.limitations == ()


def test_framework_sink_used_as_data_keeps_finding_and_capture_limitation():
    source = """import { redirect as go } from 'next/navigation';
function f(raw) {
  const fn = go;
  return go(new URL(raw, 'https://test').pathname);
}"""
    result = detailed(source)
    assert result.findings == ((4, 10),)
    assert any(lim.reason == "captured-binding" for lim in result.limitations)


@pytest.mark.parametrize("source", [
    """import { NextResponse } from 'next/server';
function f(raw) {
  const base = NextResponse.origin;
  return NextResponse.redirect(new URL(raw, base).pathname);
}""",
    """import { redirect as go } from 'next/navigation';
function f(raw) {
  const fn = go;
  return go(new URL(raw, 'https://test').pathname);
}""",
    """import { NextResponse } from './other';
function f(raw) {
  return NextResponse.redirect(new URL(raw, 'https://test').pathname);
}""",
    """import { origin } from './settings';
function f(raw) {
  return Response.redirect(new URL(raw, origin).pathname);
}""",
])
def test_uncertain_or_data_imports_remain_captured(source):
    result = detailed(source)
    assert any(lim.reason == "captured-binding" for lim in result.limitations)


def test_url_typed_parameter_pathname_is_detected():
    source = """function f(u: URL) {
  return Response.redirect(u.pathname);
}"""
    result = detailed(source)
    assert result.findings == ((2, 10),)
    assert result.limitations == ()


def test_url_typed_parameter_guarded_pathname_is_quiet():
    source = r"""function f(u: URL) {
  const target = u.pathname + u.search + u.hash;
  if (target.startsWith('//') || target.startsWith('/\\')) return '/';
  return Response.redirect(target);
}"""
    result = detailed(source)
    assert result.findings == ()
    assert result.limitations == ()


def test_typed_url_parameter_in_same_file_helper():
    source = """function path(u: URL) { return u.pathname + u.search + u.hash; }
function f(raw) {
  return Response.redirect(path(new URL(raw, 'https://test')));
}"""
    result = detailed(source)
    assert result.findings == ((3, 10),)
    assert result.limitations == ()


def test_unresolved_pathname_receiver_is_not_assumed_proven_url():
    source = """function f(value) {
  return Response.redirect(value.pathname);
}"""
    result = detailed(source)
    assert result.findings == ((2, 10),)
    assert any(lim.reason == "unresolved-pathname-receiver" and lim.line == 2
               for lim in result.limitations)


def test_guarded_unresolved_pathname_is_quiet_but_incomplete():
    source = r"""function f(value) {
  const target = value.pathname;
  if (target.startsWith('//') || target.startsWith('/\\')) return '/';
  return Response.redirect(target);
}"""
    result = detailed(source)
    assert result.findings == ()
    assert any(lim.reason == "unresolved-pathname-receiver" for lim in result.limitations)


@pytest.mark.parametrize("sink", [
    "new Response(null, {headers: {Location: target}})",
    "new Response(null, {headers: {'location': target}})",
    "new Response(null, {headers: {['Location']: target}})",
    "res.writeHead(302, {Location: target})",
    "res.writeHead(302, 'Found', {'location': target})",
])
def test_location_header_objects_detect_helper_path(sink):
    source = f"""function path(raw) {{
  const parsed = new URL(raw, 'https://test');
  return parsed.pathname + parsed.search + parsed.hash;
}}
function f(raw, res) {{
  const target = path(raw);
  return {sink};
}}"""
    result = detailed(source)
    assert result.findings == ((7, 10),)
    assert result.limitations == ()


@pytest.mark.parametrize("sink", [
    "new Response(null, {headers: {Location: target}})",
    "res.writeHead(302, {Location: target})",
])
def test_guarded_location_header_objects_are_quiet(sink):
    source = rf"""function path(raw) {{
  const parsed = new URL(raw, 'https://test');
  return parsed.pathname + parsed.search + parsed.hash;
}}
function f(raw, res) {{
  const target = path(raw);
  if (target.startsWith('//') || target.startsWith('/\\')) return '/';
  return {sink};
}}"""
    result = detailed(source)
    assert result.findings == ()
    assert result.limitations == ()


@pytest.mark.parametrize("sink", [
    "new Response(null, {headers: {'x-debug': path}})",
    "new Response(null, {headers: {Location: '/fixed'}})",
    "new Response(null, {status: 200})",
    "res.writeHead(302, {'x-debug': path})",
    "res.writeHead(302, {Location: '/fixed'})",
])
def test_nonredirect_or_fixed_response_headers_are_quiet(sink):
    source = f"""function f(raw, res) {{
  const path = new URL(raw, 'https://test').pathname;
  return {sink};
}}"""
    result = detailed(source)
    assert result.findings == ()
    assert result.limitations == ()


@pytest.mark.parametrize("sink", [
    "new Response(null, options)",
    "new Response(null, {headers})",
    "new Response(null, {headers: headers})",
    "new Response(null, {headers: {[key]: path}})",
    "new Response(null, {headers: [['Location', path]]})",
    "res.writeHead(302, headers)",
    "res.writeHead(302, 'Found', headers)",
    "res.writeHead(302, {[key]: path})",
])
def test_unmodeled_header_flows_report_limitations(sink):
    source = f"""function f(raw, res, options, headers, key) {{
  const path = new URL(raw, 'https://test').pathname;
  return {sink};
}}"""
    result = detailed(source)
    assert any(lim.reason == "unsupported-header-flow" for lim in result.limitations)


def test_header_spread_limitation_keeps_known_location_finding():
    source = """function f(raw, res, headers) {
  const target = new URL(raw, 'https://test').pathname;
  return res.writeHead(302, {...headers, Location: target});
}"""
    result = detailed(source)
    assert result.findings == ((3, 10),)
    assert any(lim.reason == "unsupported-header-flow" for lim in result.limitations)


def test_response_init_spread_limitation_keeps_known_location_finding():
    source = """function f(raw, options) {
  const target = new URL(raw, 'https://test').pathname;
  return new Response(null, {...options, headers: {Location: target}});
}"""
    result = detailed(source)
    assert result.findings == ((3, 10),)
    assert any(lim.reason == "unsupported-header-flow" for lim in result.limitations)


@pytest.mark.parametrize("sink", [
    "new Response(null, {headers: {Location: path}})",
    "res.writeHead(302, {Location: path})",
])
def test_header_sink_in_condition_is_incomplete(sink):
    source = f"""function f(raw, res) {{
  const path = new URL(raw, 'https://test').pathname;
  if ({sink}) return;
}}"""
    assert any(lim.reason == "condition-side-effect" for lim in detailed(source).limitations)


def test_shorthand_location_header_is_detected():
    source = """function f(raw, res) {
  const Location = new URL(raw, 'https://test').pathname;
  return res.writeHead(302, {Location});
}"""
    assert detailed(source).findings == ((3, 10),)
