"""Bounded same-file redirect analysis for JavaScript and TypeScript.

This is a heuristic, not complete JavaScript dataflow. It handles straight-line
locals, simple early-return guards, try/catch, and selected same-file functions
and anonymous callbacks. Unknown values are potentially external, but findings
require an untrusted URL pathname-derived value. Closures and captured locals,
loops, finally blocks, lexical shadowing, object mutation, dynamic properties,
and indirect sinks are not fully modeled. Router receivers are recognized by
name or simple local alias, not type resolution. Both false positives and false
negatives are possible. The recognized prefix checks are not a complete
same-origin validation: they do not prove a value is root-relative or exclude
all schemes. Limitation detection is heuristic and file-local; an empty
limitations tuple does not prove complete coverage, especially for imported
flows or unsupported constructs with no recognizable pathname/URL anchor.
TypeScript's bare ``URL`` parameter annotation is used as a hint, not runtime
type proof; unresolved pathname receivers are reported as limitations.
Response and writeHead Location headers are modeled for inline object literals;
opaque, spread, and dynamically keyed headers produce limitations.
JavaScript is parsed using the TSX grammar.
Tree-sitter and tree-sitter-typescript must be installed by the caller.
"""

from dataclasses import dataclass, field
from pathlib import PurePath

from tree_sitter import Language, Parser
import tree_sitter_typescript


@dataclass(frozen=True, order=True)
class RedirectLimitation:
    """A detected coverage limitation at a 1-based line and byte column."""

    line: int
    column: int
    reason: str


@dataclass(frozen=True)
class RedirectAnalysis:
    """Immutable findings and detected limitations for one source file."""

    findings: tuple[tuple[int, int], ...]
    limitations: tuple[RedirectLimitation, ...]


@dataclass(frozen=True)
class _Value:
    risky: bool = False
    key: object = None
    url: bool = False
    guarded: bool = False
    pathname: bool = False
    router: bool = False


_SAFE = _Value()
_UNKNOWN = _Value(True, ("unknown",))
_BOTH = frozenset(("//", "/\\"))


@dataclass
class _State:
    env: dict = field(default_factory=dict)
    guards: dict = field(default_factory=dict)

    def copy(self):
        return _State(self.env.copy(), self.guards.copy())

    def safe(self, value):
        return (not value.risky or value.guarded
                or self.guards.get(value.key, frozenset()) >= _BOTH)


class _Analyzer:
    def __init__(self, source, root):
        self.source = source
        self.root = root
        self.functions = {}
        self.definitions = {}
        self.callbacks = []
        self.findings = set()
        self.runtime_limitations = set()
        self.duplicates = []
        self.active = set()
        self.calls = 0
        self._collect(root)
        self.known_sink_imports, self.sink_imports = self._known_sink_imports()

    def text(self, node):
        return self.source[node.start_byte:node.end_byte].decode("utf-8")

    def _collect(self, node):
        if node.type in ("function_declaration", "generator_function_declaration"):
            name = node.child_by_field_name("name")
            if name:
                self.register_function(self.text(name), node)
        elif node.type == "variable_declarator":
            name = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if name and name.type == "identifier" and value and value.type in (
                    "arrow_function", "function_expression"):
                self.register_function(self.text(name), value)
        elif node.type == "arguments":
            for child in node.named_children:
                if child.type in ("arrow_function", "function_expression"):
                    self.callbacks.append(child)
        for child in node.named_children:
            self._collect(child)

    def register_function(self, name, node):
        if name in self.functions:
            self.duplicates.append(node)
        self.functions[name] = node
        self.definitions.setdefault(name, []).append(node)

    def _known_sink_imports(self):
        known = {
            ("next/server", "NextResponse"): "object",
            ("next/navigation", "redirect"): "function",
            ("next/navigation", "permanentRedirect"): "function",
            ("react-router", "redirect"): "function",
            ("react-router-dom", "redirect"): "function",
            ("@remix-run/node", "redirect"): "function",
        }
        candidates = {}
        imports = []
        stack = [self.root]
        while stack:
            node = stack.pop()
            if node.type == "import_statement":
                imports.append(node)
            stack.extend(node.named_children)
        for statement in imports:
            source = statement.child_by_field_name("source")
            module = self.string(source) if source else None
            pending = list(statement.named_children)
            while pending:
                node = pending.pop()
                if node.type == "import_specifier":
                    imported = node.child_by_field_name("name")
                    alias = node.child_by_field_name("alias") or imported
                    kind = known.get((module, self.text(imported))) if imported else None
                    if kind and alias:
                        candidates[self.text(alias)] = kind
                else:
                    pending.extend(node.named_children)

        # A known import is exempt only if every reference is a direct sink call.
        used_otherwise = set()
        stack = [self.root]
        while stack:
            node = stack.pop()
            if node.type == "import_statement":
                continue
            if node.type in ("identifier", "shorthand_property_identifier"):
                name = self.text(node)
                kind = candidates.get(name)
                if kind:
                    parent = node.parent
                    is_sink = False
                    if kind == "function" and parent and parent.type == "call_expression":
                        is_sink = parent.child_by_field_name("function") == node
                    elif kind == "object" and parent and parent.type == "member_expression":
                        prop = parent.child_by_field_name("property")
                        call = parent.parent
                        is_sink = (parent.child_by_field_name("object") == node
                                   and prop and self.text(prop) == "redirect"
                                   and call and call.type == "call_expression"
                                   and call.child_by_field_name("function") == parent)
                    if not is_sink:
                        used_otherwise.add(name)
            stack.extend(node.named_children)
        return candidates, {name: kind for name, kind in candidates.items() if name not in used_otherwise}

    def _local_url_query_mutation(self, call, nodes):
        func = call.child_by_field_name("function")
        prop = func.child_by_field_name("property") if func else None
        receiver = func.child_by_field_name("object") if func else None
        if (not prop or self.text(prop) not in ("set", "append", "delete", "sort")
                or not receiver or receiver.type != "member_expression"):
            return False
        member = receiver.child_by_field_name("property")
        obj = receiver.child_by_field_name("object")
        if not member or self.text(member) != "searchParams" or not obj or obj.type != "identifier":
            return False
        name = self.text(obj)
        function_types = {"function_declaration", "generator_function_declaration",
                          "function_expression", "generator_function", "arrow_function",
                          "method_definition"}

        def scope_of(node):
            parent = node.parent
            while parent and parent.type not in function_types and parent.type != "program":
                parent = parent.parent
            return parent

        scope = scope_of(call)
        if not scope:
            return False
        declarations = []
        for node in nodes:
            if node.type == "identifier" and self.text(node) == "URL":
                parent = node.parent
                if not (parent and parent.type == "new_expression"
                        and parent.child_by_field_name("constructor") == node):
                    return False
            if node.type == "variable_declarator":
                ident = node.child_by_field_name("name")
                if ident and ident.type == "identifier" and self.text(ident) == name and scope_of(node) == scope:
                    declarations.append(node)
        if len(declarations) != 1:
            return False
        declaration = declarations[0]
        value = declaration.child_by_field_name("value")
        decl_stmt = declaration.parent
        if (declaration.start_byte >= call.start_byte or not decl_stmt
                or decl_stmt.type != "lexical_declaration"
                or not decl_stmt.children or decl_stmt.children[0].type != "const"
                or not value or value.type != "new_expression"):
            return False
        constructor = value.child_by_field_name("constructor")
        if not constructor or self.text(constructor) != "URL":
            return False
        block = decl_stmt.parent
        if not block or not (block.start_byte <= call.start_byte < call.end_byte <= block.end_byte):
            return False

        for node in nodes:
            if node.type != "identifier" or self.text(node) != name or node == declaration.child_by_field_name("name"):
                continue
            if not (scope.start_byte <= node.start_byte < scope.end_byte):
                continue
            if scope_of(node) != scope:
                return False
            if node.start_byte >= call.start_byte:
                continue
            parent = node.parent
            if not parent or parent.type != "member_expression" or parent.child_by_field_name("object") != node:
                return False
            property_node = parent.child_by_field_name("property")
            property_name = self.text(property_node) if property_node else ""
            if property_name not in ("pathname", "search", "hash", "origin", "href", "searchParams"):
                return False
            enclosing = parent.parent
            if enclosing and enclosing.type in ("assignment_expression", "augmented_assignment_expression",
                                                 "update_expression"):
                return False
            if property_name == "searchParams":
                method = enclosing.child_by_field_name("property") if enclosing and enclosing.type == "member_expression" else None
                invocation = enclosing.parent if enclosing else None
                if (not method or self.text(method) not in ("set", "append", "delete", "sort")
                        or not invocation or invocation.type != "call_expression"
                        or invocation.child_by_field_name("function") != enclosing):
                    return False
        return True

    def limit(self, node, reason):
        self.runtime_limitations.add(RedirectLimitation(
            node.start_point.row + 1, node.start_point.column + 1, reason))

    def limitations(self):
        """Find selected unsupported constructs in files with redirect-relevant syntax."""
        nodes = []
        stack = [self.root]
        while stack:
            node = stack.pop()
            nodes.append(node)
            stack.extend(reversed(node.named_children))
        has_pathname = any(
            (node.type == "property_identifier" and self.text(node) == "pathname")
            or (node.type == "string" and self.string(node) == "pathname")
            for node in nodes
        )
        has_url = any(node.type == "new_expression"
                      and node.child_by_field_name("constructor")
                      and self.text(node.child_by_field_name("constructor")) == "URL"
                      for node in nodes)
        has_sink = any(
            (node.type == "property_identifier"
             and self.text(node) in ("redirect", "push", "setHeader", "set", "header", "writeHead", "location"))
            or (node.type == "identifier" and self.text(node) in ("redirect", "location"))
            or (node.type == "new_expression" and node.child_by_field_name("constructor")
                and self.text(node.child_by_field_name("constructor")) == "Response")
            for node in nodes
        )
        if not (has_pathname or (has_url and has_sink)):
            return tuple(sorted(self.runtime_limitations))

        found = set(self.runtime_limitations)

        def add(node, reason):
            found.add(RedirectLimitation(node.start_point.row + 1,
                                         node.start_point.column + 1, reason))

        for node in self.duplicates:
            add(node, "duplicate-function-name")
        for node in nodes:
            if node.type in ("for_statement", "for_in_statement", "while_statement", "do_statement"):
                add(node, "loop")
            elif node.type == "finally_clause":
                add(node, "finally")
            elif node.type in ("switch_statement", "with_statement", "labeled_statement",
                               "yield_expression"):
                add(node, "unsupported-control-flow")
            elif node.type == "if_statement":
                condition = node.child_by_field_name("condition")
                pending = [condition] if condition else []
                while pending:
                    part = pending.pop()
                    if part.type in ("assignment_expression", "augmented_assignment_expression",
                                     "update_expression"):
                        add(part, "condition-side-effect")
                    if part.type == "call_expression":
                        fn = part.child_by_field_name("function")
                        prop = fn.child_by_field_name("property") if fn else None
                        name = self.text(prop) if prop else self.text(fn) if fn else ""
                        if name in ("redirect", "push", "setHeader", "set", "header", "writeHead"):
                            add(part, "condition-side-effect")
                    if part.type == "new_expression":
                        constructor = part.child_by_field_name("constructor")
                        if constructor and self.text(constructor) == "Response":
                            add(part, "condition-side-effect")
                    pending.extend(part.named_children)
            elif node.type in ("method_definition", "class_declaration", "class"):
                add(node, "class-or-method")
            elif node.type == "subscript_expression":
                add(node, "dynamic-property")
            elif node.type == "variable_declarator":
                name = node.child_by_field_name("name")
                value = node.child_by_field_name("value")
                if name and name.type != "identifier":
                    add(node, "destructuring")
                elif value and value.type == "identifier" and self.text(value) in self.functions:
                    add(node, "function-alias")
            elif node.type in ("required_parameter", "optional_parameter"):
                pattern = node.child_by_field_name("pattern")
                if (pattern and pattern.type != "identifier") or node.child_by_field_name("value"):
                    add(node, "unsupported-parameter")
            elif node.type in ("assignment_expression", "augmented_assignment_expression",
                               "update_expression"):
                left = node.child_by_field_name("left") or node.child_by_field_name("argument")
                if left and left.type in ("member_expression", "subscript_expression") and not self.is_location(left):
                    add(node, "property-mutation")
            elif node.type == "call_expression":
                func = node.child_by_field_name("function")
                if func and func.type == "member_expression":
                    prop = func.child_by_field_name("property")
                    if prop and self.text(prop) in (
                            "set", "append", "delete", "splice", "pop", "shift",
                            "unshift", "sort", "reverse", "fill", "copyWithin"):
                        args = node.child_by_field_name("arguments")
                        is_header = (self.text(prop) == "set" and args and args.named_children
                                     and self.string(args.named_children[0])
                                     and self.string(args.named_children[0]).lower() == "location")
                        if not is_header and not self._local_url_query_mutation(node, nodes):
                            add(node, "possible-mutation")

        # Track declarations by enclosing function. A function's free reference
        # to an outer variable cannot be evaluated using the current local model.
        function_types = {"function_declaration", "generator_function_declaration",
                          "function_expression", "generator_function", "arrow_function",
                          "method_definition"}
        scopes = {None: {"node": self.root, "parent": None, "declared": set(), "refs": set()}}

        def names(pattern):
            if pattern is None:
                return set()
            if pattern.type in ("identifier", "shorthand_property_identifier_pattern"):
                return {self.text(pattern)}
            if pattern.type in ("required_parameter", "optional_parameter"):
                return names(pattern.child_by_field_name("pattern"))
            result = set()
            for part in pattern.named_children:
                if part.type not in ("type_annotation", "type_identifier"):
                    result.update(names(part))
            return result

        def visit(node, scope):
            if node.type in function_types:
                name = node.child_by_field_name("name")
                if node.type in ("function_declaration", "generator_function_declaration") and name:
                    scopes[scope]["declared"].add(self.text(name))
                key = (node.start_byte, node.end_byte)
                scopes[key] = {"node": node, "parent": scope, "declared": set(), "refs": set()}
                scope = key
                params = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
                scopes[scope]["declared"].update(names(params))
                if name and name.type == "identifier":
                    scopes[scope]["declared"].add(self.text(name))
            elif node.type == "variable_declarator":
                scopes[scope]["declared"].update(names(node.child_by_field_name("name")))
            elif node.type == "catch_clause":
                scopes[scope]["declared"].update(names(node.child_by_field_name("parameter")))
            elif node.type == "import_statement":
                scopes[scope]["declared"].update(names(node))
            if node.type in ("identifier", "shorthand_property_identifier"):
                scopes[scope]["refs"].add(self.text(node))
            for child in node.named_children:
                visit(child, scope)

        visit(self.root, None)
        for key, info in scopes.items():
            if key is None:
                continue
            free = info["refs"] - info["declared"] - self.functions.keys() - self.sink_imports.keys()
            parent = info["parent"]
            while parent in scopes:
                if free & scopes[parent]["declared"]:
                    add(info["node"], "captured-binding")
                    break
                parent = scopes[parent]["parent"]
                if parent is None:
                    if free & scopes[None]["declared"]:
                        add(info["node"], "captured-binding")
                    break
        return tuple(sorted(found))

    def value(self, node, state):
        if node is None:
            return _SAFE
        kind = node.type
        if kind in ("string", "number", "true", "false", "null", "undefined"):
            return _SAFE
        if kind in ("identifier", "shorthand_property_identifier"):
            name = self.text(node)
            return state.env.get(name, _Value(True, ("identifier", name), router=name == "router"))
        if kind in ("parenthesized_expression", "as_expression", "non_null_expression",
                    "satisfies_expression", "await_expression", "template_substitution"):
            return self.value(node.named_children[0], state) if node.named_children else _SAFE
        if kind == "new_expression":
            constructor = node.child_by_field_name("constructor")
            args = node.child_by_field_name("arguments")
            if constructor and self.text(constructor) == "Response":
                arguments = args.named_children if args else []
                values = [self.value(arguments[0], state)] if arguments else []
                if len(arguments) > 1:
                    values.append(self.response_init(arguments[1], node, state))
                values.extend(self.value(arg, state) for arg in arguments[2:])
                return self.combine(node, values, state)
            values = [self.value(c, state) for c in args.named_children] if args else []
            if constructor and self.text(constructor) == "URL":
                first = values[0] if values else _UNKNOWN
                return _Value(first.risky, ("url", node.start_byte), True,
                              guarded=first.pathname and state.safe(first),
                              pathname=first.pathname)
            return self.combine(node, values, state)
        if kind in ("member_expression", "subscript_expression"):
            obj = node.child_by_field_name("object")
            prop = node.child_by_field_name("property")
            base = self.value(obj, state)
            if prop and self.text(prop) == "pathname":
                if not base.url:
                    self.limit(node, "unresolved-pathname-receiver")
                return _Value(base.risky, ("pathname", node.start_byte), pathname=base.risky)
            if prop and self.text(prop) in ("search", "hash", "origin") and base.url:
                return _Value(base.risky, ("urlpart", node.start_byte))
            return _Value(base.risky, ("member", node.start_byte),
                          router=bool(prop and self.text(prop) == "router"))
        if kind == "call_expression":
            return self.call(node, state)
        if kind == "ternary_expression":
            values = [self.value(node.child_by_field_name("consequence"), state),
                      self.value(node.child_by_field_name("alternative"), state)]
            return _Value(any(v.risky for v in values), ("expression", node.start_byte),
                          guarded=all(state.safe(v) for v in values),
                          pathname=any(v.pathname for v in values))
        if kind == "assignment_expression":
            right = self.value(node.child_by_field_name("right"), state)
            left = node.child_by_field_name("left")
            if left:
                if self.is_location(left):
                    if right.pathname and not state.safe(right):
                        self.record(node)
                elif left.type == "identifier":
                    if self.text(left) == "router":
                        right = _Value(right.risky, right.key, right.url, right.guarded,
                                       right.pathname, True)
                    state.env[self.text(left)] = right
            return right
        if kind in ("binary_expression", "template_string"):
            return self.combine(node, [self.value(c, state) for c in node.named_children
                                       if c.type not in ("string_fragment", "escape_sequence")], state)
        if kind in ("unary_expression", "update_expression"):
            return self.combine(node, [self.value(c, state) for c in node.named_children], state)
        pending = list(node.named_children)
        while pending:
            child = pending.pop()
            if (child.type in ("identifier", "shorthand_property_identifier")
                    and state.env.get(self.text(child), _SAFE).pathname):
                self.limit(node, "unsupported-expression-flow")
                break
            pending.extend(child.named_children)
        return _Value(True, ("unknown", node.start_byte))

    def combine(self, node, values, state):
        return _Value(any(v.risky for v in values), ("expression", node.start_byte),
                      pathname=any(v.pathname for v in values))

    def record(self, node):
        self.findings.add((node.start_point.row + 1, node.start_point.column + 1))

    def is_location(self, node):
        text = self.text(node)
        return text in ("location", "location.href", "window.location", "window.location.href",
                        "document.location", "document.location.href")

    def object_key(self, node):
        if node.type in ("property_identifier", "shorthand_property_identifier"):
            return self.text(node)
        if node.type == "string":
            return self.string(node)
        if node.type == "computed_property_name" and len(node.named_children) == 1:
            return self.string(node.named_children[0])
        return None

    def headers(self, node, sink, state):
        if node.type != "object":
            value = self.value(node, state)
            self.limit(node, "unsupported-header-flow")
            return value
        values = []
        for item in node.named_children:
            if item.type == "pair":
                key = item.child_by_field_name("key")
                expression = item.child_by_field_name("value")
                name = self.object_key(key) if key else None
                if name is None:
                    self.limit(item, "unsupported-header-flow")
                value = self.value(expression, state)
                values.append(value)
                if name and name.lower() == "location" and value.pathname and not state.safe(value):
                    self.record(sink)
            elif item.type == "shorthand_property_identifier":
                value = self.value(item, state)
                values.append(value)
                if self.text(item).lower() == "location" and value.pathname and not state.safe(value):
                    self.record(sink)
            else:
                self.limit(item, "unsupported-header-flow")
                values.append(self.value(item, state))
        return self.combine(node, values, state)

    def response_init(self, node, sink, state):
        if node.type != "object":
            value = self.value(node, state)
            self.limit(node, "unsupported-header-flow")
            return value
        values = []
        for item in node.named_children:
            if item.type == "pair":
                key = item.child_by_field_name("key")
                expression = item.child_by_field_name("value")
                name = self.object_key(key) if key else None
                if name is None:
                    self.limit(item, "unsupported-header-flow")
                if name == "headers":
                    values.append(self.headers(expression, sink, state))
                else:
                    values.append(self.value(expression, state))
            elif item.type == "shorthand_property_identifier" and self.text(item) == "headers":
                self.limit(item, "unsupported-header-flow")
                values.append(self.value(item, state))
            else:
                if item.type != "shorthand_property_identifier":
                    self.limit(item, "unsupported-header-flow")
                values.append(self.value(item, state))
        return self.combine(node, values, state)

    def call(self, node, state):
        func = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        args = args_node.named_children if args_node else []
        prop = func.child_by_field_name("property") if func and func.type == "member_expression" else None
        if prop and self.text(prop) == "writeHead":
            header_index = None
            if len(args) >= 3:
                header_index = 2
            elif len(args) == 2 and args[1].type != "string":
                header_index = 1
            for index, arg in enumerate(args):
                if index == header_index:
                    self.headers(arg, node, state)
                else:
                    self.value(arg, state)
            return _Value(True, ("call", node.start_byte))
        values = [self.value(arg, state) for arg in args]
        if not func:
            return _Value(True, ("call", node.start_byte))
        if func.type == "identifier":
            name = self.text(func)
            if name in self.functions:
                results = [self.run_function(name, values, definition)
                           for definition in self.definitions[name]]
                return _Value(any(v.risky for v in results), ("call", node.start_byte),
                              all(v.url for v in results),
                              all(not v.risky or v.guarded for v in results),
                              any(v.pathname for v in results), all(v.router for v in results))
            is_sink = (name == "redirect" or
                       (self.known_sink_imports.get(name) == "function" and name not in state.env))
            if is_sink and values and values[0].pathname and not state.safe(values[0]):
                self.record(node)
            if name in ("decodeURIComponent", "decodeURI", "String") and values:
                return self.combine(node, values[:1], state)
            if not is_sink and any(v.pathname for v in values):
                self.limit(node, "unknown-call-flow")
            return _Value(True, ("call", node.start_byte))
        if func.type == "member_expression":
            prop = func.child_by_field_name("property")
            obj = func.child_by_field_name("object")
            name = self.text(prop) if prop else ""
            receiver = self.value(obj, state) if obj else _SAFE
            is_sink = name == "redirect" or (name == "push" and receiver.router)
            if is_sink:
                index = 1 if name == "redirect" and len(args) > 1 and args[0].type == "number" else 0
                if (len(values) > index and values[index].pathname
                        and not state.safe(values[index])):
                    self.record(node)
            elif name in ("setHeader", "set", "header") and len(args) >= 2:
                if self.string(args[0]) and self.string(args[0]).lower() == "location":
                    is_sink = True
                    if values[1].pathname and not state.safe(values[1]):
                        self.record(node)
            if not is_sink and name != "startsWith" and (
                    receiver.pathname or any(v.pathname for v in values)):
                self.limit(node, "unknown-call-flow")
            # URL searchParams.get and unknown methods are external inputs.
        return _Value(True, ("call", node.start_byte))

    def string(self, node):
        if node.type != "string":
            return None
        raw = self.text(node)[1:-1]
        # Only the two relevant prefix literals need decoding.
        return raw.replace("\\\\", "\\").replace("\\/", "/")

    def rejected(self, condition, state):
        """Return prefix tests guaranteed false when condition is false."""
        while condition and condition.type == "parenthesized_expression":
            condition = condition.named_children[0]
        if not condition:
            return {}
        if condition.type == "binary_expression":
            left = condition.child_by_field_name("left")
            right = condition.child_by_field_name("right")
            between = self.source[left.end_byte:right.start_byte].decode().strip()
            if between == "||":
                result = self.rejected(left, state)
                for key, prefixes in self.rejected(right, state).items():
                    result[key] = result.get(key, frozenset()) | prefixes
                return result
        if condition.type == "call_expression":
            fn = condition.child_by_field_name("function")
            args = condition.child_by_field_name("arguments")
            if fn and fn.type == "member_expression" and args and len(args.named_children) == 1:
                prop = fn.child_by_field_name("property")
                obj = fn.child_by_field_name("object")
                prefix = self.string(args.named_children[0])
                if prop and self.text(prop) == "startsWith" and prefix in _BOTH:
                    value = self.value(obj, state)
                    return {value.key: frozenset((prefix,))}
        return {}

    def merge(self, node, state, first, second):
        for key in state.env.keys() | first.env.keys() | second.env.keys():
            a, b = first.env.get(key, _UNKNOWN), second.env.get(key, _UNKNOWN)
            state.env[key] = a if a == b else _Value(
                a.risky or b.risky, ("join", node.start_byte, key),
                guarded=first.safe(a) and second.safe(b),
                pathname=a.pathname or b.pathname, router=a.router and b.router)
        state.guards = {k: v & second.guards.get(k, frozenset())
                        for k, v in first.guards.items()}

    def statements(self, node, state):
        """Return (possible return values, whether execution can continue)."""
        returns = []
        children = node.named_children if node.type in ("program", "statement_block") else [node]
        for child in children:
            kind = child.type
            if kind in ("function_declaration", "generator_function_declaration"):
                continue
            if kind == "export_statement":
                for c in child.named_children:
                    if c.type not in ("function_declaration", "generator_function_declaration"):
                        self.statements(c, state)
            elif kind in ("lexical_declaration", "variable_declaration"):
                for decl in child.named_children:
                    name = decl.child_by_field_name("name")
                    val = decl.child_by_field_name("value")
                    if name and name.type == "identifier":
                        name_text = self.text(name)
                        value = self.value(val, state)
                        if name_text == "router":
                            value = _Value(value.risky, value.key, value.url, value.guarded,
                                           value.pathname, True)
                        state.env[name_text] = value
            elif kind in ("return_statement", "throw_statement"):
                if child.named_children:
                    value = self.value(child.named_children[0], state)
                    if kind == "return_statement":
                        returns.append(_Value(value.risky, value.key, value.url, state.safe(value),
                                              value.pathname, value.router))
                return returns, False
            elif kind == "if_statement":
                cond = child.child_by_field_name("condition")
                yes = child.child_by_field_name("consequence")
                no = child.child_by_field_name("alternative")
                yes_state = state.copy()
                yes_ret, yes_cont = self.statements(yes, yes_state) if yes else ([], True)
                returns.extend(yes_ret)
                no_state = state.copy()
                if not yes_cont:
                    for key, prefixes in self.rejected(cond, state).items():
                        no_state.guards[key] = no_state.guards.get(key, frozenset()) | prefixes
                no_ret, no_cont = self.statements(no, no_state) if no else ([], True)
                returns.extend(no_ret)
                if not yes_cont and not no_cont:
                    return returns, False
                if not yes_cont:
                    state.env, state.guards = no_state.env, no_state.guards
                elif not no_cont:
                    state.env, state.guards = yes_state.env, yes_state.guards
                else:
                    self.merge(child, state, yes_state, no_state)
            elif kind == "try_statement":
                body = child.child_by_field_name("body")
                handler = child.child_by_field_name("handler")
                finalizer = child.child_by_field_name("finalizer")
                try_state, catch_state = state.copy(), state.copy()
                try_returns, try_cont = self.statements(body, try_state) if body else ([], True)
                catch_body = handler.child_by_field_name("body") if handler else None
                catch_returns, catch_cont = (self.statements(catch_body, catch_state)
                                             if catch_body else ([], False))
                returns.extend(try_returns)
                returns.extend(catch_returns)
                if finalizer:
                    final_body = finalizer.child_by_field_name("body")
                    final_returns, _ = self.statements(final_body, state.copy()) if final_body else ([], True)
                    returns.extend(final_returns)
                if not try_cont and not catch_cont:
                    return returns, False
                if not try_cont:
                    state.env, state.guards = catch_state.env, catch_state.guards
                elif not catch_cont:
                    state.env, state.guards = try_state.env, try_state.guards
                else:
                    self.merge(child, state, try_state, catch_state)
            elif kind == "else_clause":
                sub, cont = self.statements(child.named_children[0], state)
                returns.extend(sub)
                if not cont:
                    return returns, False
            elif kind == "statement_block":
                sub, cont = self.statements(child, state)
                returns.extend(sub)
                if not cont:
                    return returns, False
            elif kind == "expression_statement" and child.named_children:
                self.value(child.named_children[0], state)
        return returns, True

    def run_function(self, name, args, node=None):
        if name in self.active:
            definition = node if node is not None else self.functions.get(name)
            if definition:
                self.limit(definition, "recursive-call")
            return _UNKNOWN
        self.calls += 1
        if self.calls > 10000 or len(self.active) >= 32:
            definition = node if node is not None else self.functions.get(name)
            if definition:
                self.limit(definition, "analysis-limit")
            return _UNKNOWN
        node = node if node is not None else self.functions[name]
        params = node.child_by_field_name("parameters")
        param = node.child_by_field_name("parameter")
        body = node.child_by_field_name("body")
        state = _State()
        if params or param:
            for index, parameter in enumerate(params.named_children if params else [param]):
                ident = parameter if parameter.type == "identifier" else next(
                    (c for c in parameter.named_children if c.type == "identifier"), None)
                if ident:
                    value = (args[index] if index < len(args) else
                             _Value(True, ("parameter", node.start_byte, index),
                                    router=self.text(ident) == "router"))
                    annotation = parameter.child_by_field_name("type")
                    if (annotation and len(annotation.named_children) == 1
                            and annotation.named_children[0].type == "type_identifier"
                            and self.text(annotation.named_children[0]) == "URL"):
                        value = _Value(value.risky, value.key, True, value.guarded,
                                       value.pathname, value.router)
                    state.env[self.text(ident)] = value
        self.active.add(name)
        try:
            if body and body.type != "statement_block":
                value = self.value(body, state)
                returns = [_Value(value.risky, value.key, value.url, state.safe(value),
                                  value.pathname, value.router)]
            else:
                returns, _ = self.statements(body, state) if body else ([], True)
        finally:
            self.active.remove(name)
        return _Value(any(v.risky for v in returns), ("call", node.start_byte),
                      url=bool(returns) and all(v.url for v in returns),
                      guarded=all(not v.risky or v.guarded for v in returns),
                      pathname=any(v.pathname for v in returns),
                      router=bool(returns) and all(v.router for v in returns))

    def run(self):
        self.statements(self.root, _State())
        for name, definitions in self.definitions.items():
            for definition in definitions:
                self.run_function(name, [], definition)
        for callback in self.callbacks:
            self.run_function(("callback", callback.start_byte), [], callback)
        return sorted(self.findings)


def analyze_detailed(path: str, data: bytes) -> RedirectAnalysis:
    """Return findings and detected analysis limitations.

    Raises ValueError for unsupported extensions, invalid UTF-8, or syntax
    errors. Locations are 1-based and columns count UTF-8 bytes. Limitations
    are conservative indicators, not an exhaustive proof of coverage.
    """
    suffix = PurePath(path).suffix.lower()
    if suffix in (".ts", ".mts", ".cts"):
        language = tree_sitter_typescript.language_typescript()
    elif suffix in (".js", ".mjs", ".cjs", ".jsx", ".tsx"):
        language = tree_sitter_typescript.language_tsx()
    else:
        raise ValueError(f"Unsupported JavaScript/TypeScript extension: {suffix!r}")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Source is not valid UTF-8") from exc
    tree = Parser(Language(language)).parse(data)
    if tree.root_node.has_error:
        raise ValueError("JavaScript/TypeScript parsing failed: source contains syntax errors")
    analyzer = _Analyzer(data, tree.root_node)
    findings = analyzer.run()
    return RedirectAnalysis(tuple(findings), analyzer.limitations())


def analyze(path: str, data: bytes) -> list[tuple[int, int]]:
    """Return findings only; use analyze_detailed to inspect coverage limitations."""
    return list(analyze_detailed(path, data).findings)
