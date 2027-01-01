"""Shared, bounded JavaScript/TypeScript analysis for the LEAS semantic detectors.

Provides parsing, lexical binding resolution, value provenance (where a value comes
from) that follows aliases, destructuring, helper functions, parameters and relative
imports, and classification of the input origin of a location. Everything is bounded:
unknown constructs yield an "unknown" label rather than a guess of safety.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import PurePosixPath
from typing import Callable, Iterator

from tree_sitter import Language, Node, Parser
import tree_sitter_typescript

FUNCTIONS = frozenset({
    "function_declaration", "function_expression", "arrow_function", "method_definition",
    "generator_function_declaration", "generator_function", "function",
})
JS_SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
_MAX_DEPTH = 12

# Provenance labels. "user" labels are attacker-influenced request data.
USER_PREFIXES = ("header:", "cookie:", "body", "query", "user-data")
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})

AUTHN = re.compile(
    r"getSession|getServerSession|\bauth\(|currentUser|getCurrentUser|requireUser|requireAuth|requireSession|"
    r"authenticate|verifySession|getUser\(|getAuthUser|\.auth\(|validateSession|getToken\(|withAuth|"
    r"isAuthenticated|session\??\.user|req\??\.user|request\??\.user|ensureLoggedIn|checkAuth|"
    r"requireLogin|getLoggedInUser|useSession|verifyAuth|authorizeRequest|getViewer",
)
ROLE = re.compile(
    r"\brole|roles\b|Role\b|isAdmin|\badmin|Admin\b|permission|Permission|\bcan[A-Z]|hasAccess|authorize|rbac|"
    r"\bscope|privilege|isStaff|isSuper|ability|\bpolicy|isOwner|isModerator|isOperator|checkAccess|hasRight",
)


@lru_cache(maxsize=2)
def _language(tsx: bool) -> Language:
    return Language(tree_sitter_typescript.language_tsx() if tsx else tree_sitter_typescript.language_typescript())


def parse(name: str, data: bytes) -> Node:
    tsx = name.lower().endswith((".js", ".jsx", ".mjs", ".cjs", ".tsx"))
    return Parser(_language(tsx)).parse(data).root_node


def walk(node: Node) -> Iterator[Node]:
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.named_children))


def key(node: Node) -> tuple[int, int, str]:
    return (node.start_byte, node.end_byte, node.type)


@dataclass(frozen=True)
class Binding:
    kind: str  # decl | param | func | import | assign
    node: Node | None = None  # value, function or declaration node
    path: tuple[str, ...] = ()  # destructuring path into the value
    index: int = -1  # parameter index
    function: Node | None = None  # function owning a parameter
    source: str = ""  # import specifier
    imported: str = ""  # imported name ("default" for default imports)
    name: str = ""


@dataclass
class Module:
    project: "Project"
    name: str
    data: bytes
    root: Node = field(init=False)

    def __post_init__(self) -> None:
        self.root = parse(self.name, self.data)
        self._text = self.data.decode("utf-8", "replace") if False else None
        self._functions: list[Node] | None = None
        self._calls: list[Node] | None = None
        self._nodes_by_type: dict[str, list[Node]] = {}
        self._imports: dict[str, Binding] | None = None
        self._top: dict[str, Binding] | None = None
        self.use_server = self._directive("use server")

    # ---- basics -------------------------------------------------------------
    def text(self, node: Node | None) -> str:
        if node is None:
            return ""
        return self.data[node.start_byte:node.end_byte].decode("utf-8", "replace")

    def position(self, node: Node) -> tuple[int, int]:
        return node.start_point[0] + 1, node.start_point[1] + 1

    def nodes(self, *types: str) -> list[Node]:
        if not self._nodes_by_type:
            for node in walk(self.root):
                self._nodes_by_type.setdefault(node.type, []).append(node)
        result: list[Node] = []
        for kind in types:
            result.extend(self._nodes_by_type.get(kind, ()))
        result.sort(key=lambda n: n.start_byte)
        return result

    def _directive(self, value: str) -> bool:
        for statement in self.root.named_children[:3]:
            if statement.type == "expression_statement" and self.text(statement).strip(" ;\"'") == value:
                return True
        return False

    @property
    def path(self) -> PurePosixPath:
        return PurePosixPath(self.name)

    # ---- functions ------------------------------------------------------------
    def functions(self) -> list[Node]:
        if self._functions is None:
            self._functions = self.nodes(*FUNCTIONS)
        return self._functions

    def enclosing_function(self, node: Node) -> Node | None:
        current = node.parent
        while current is not None:
            if current.type in FUNCTIONS:
                return current
            current = current.parent
        return None

    def outer_functions(self, node: Node) -> list[Node]:
        result: list[Node] = []
        current = self.enclosing_function(node)
        while current is not None:
            result.append(current)
            current = self.enclosing_function(current)
        return result

    def function_name(self, function: Node) -> str:
        name = function.child_by_field_name("name")
        if name is not None:
            return self.text(name)
        parent = function.parent
        while parent is not None and parent.type in (
            "parenthesized_expression", "as_expression", "satisfies_expression", "arguments", "call_expression",
        ):
            if parent.type == "call_expression" and parent.parent is not None and parent.parent.type != "variable_declarator":
                if parent.parent.type not in ("pair", "assignment_expression", "export_statement", "arguments"):
                    break
            parent = parent.parent
        if parent is None:
            return ""
        if parent.type == "variable_declarator":
            return self.text(parent.child_by_field_name("name"))
        if parent.type == "pair":
            return self.text(parent.child_by_field_name("key")).strip("'\"")
        if parent.type == "assignment_expression":
            return self.text(parent.child_by_field_name("left")).split(".")[-1]
        if parent.type == "export_statement":
            return "default"
        return ""

    def parameters(self, function: Node) -> list[Node]:
        params = function.child_by_field_name("parameters")
        if params is None:
            single = function.child_by_field_name("parameter")
            return [single] if single is not None else []
        return [p for p in params.named_children if p.type not in ("comment",)]

    @staticmethod
    def param_pattern(param: Node) -> Node:
        if param.type in ("required_parameter", "optional_parameter"):
            pattern = param.child_by_field_name("pattern")
            return pattern if pattern is not None else param
        if param.type == "assignment_pattern":
            left = param.child_by_field_name("left")
            return left if left is not None else param
        return param

    def body(self, function: Node) -> Node | None:
        return function.child_by_field_name("body")

    def returns(self, function: Node) -> list[Node]:
        body = self.body(function)
        if body is None:
            return []
        if body.type != "statement_block":
            return [body]
        result: list[Node] = []
        for node in walk(body):
            if node.type == "return_statement" and self.enclosing_function(node) == function:
                if node.named_children:
                    result.append(node.named_children[0])
        return result

    def is_exported(self, function: Node) -> bool:
        current = function.parent
        for _ in range(4):
            if current is None:
                return False
            if current.type == "export_statement":
                return True
            current = current.parent
        name = self.function_name(function)
        if not name:
            return False
        for statement in self.root.named_children:
            if statement.type == "export_statement":
                clause = self.text(statement)
                if re.search(rf"\b{re.escape(name)}\b", clause) and "{" in clause and "from" not in clause:
                    return True
            if statement.type == "expression_statement" and re.search(
                rf"module\.exports|exports\.{re.escape(name)}", self.text(statement)
            ) and re.search(rf"\b{re.escape(name)}\b", self.text(statement)):
                return True
        return False

    # ---- handlers and origin ------------------------------------------------------------
    def is_route_file(self) -> bool:
        lower = self.name.lower()
        return bool(
            re.search(r"(^|/)route\.(t|j)sx?$|(^|/)pages/api/|(^|/)api/.*\.(t|j)sx?$", lower)
        ) or self.use_server

    def is_handler(self, function: Node) -> bool:
        name = self.function_name(function)
        if name in HTTP_METHODS and self.is_exported(function):
            return True
        if self.use_server and self.is_exported(function):
            return True
        lower = self.name.lower()
        if "pages/api/" in lower and (name == "default" or name == "handler") :
            return True
        call = function.parent.parent if function.parent is not None else None
        if call is not None and call.type == "call_expression":
            callee = self.text(call.child_by_field_name("function"))
            if re.search(r"(^|\.)(get|post|put|patch|delete|all|use|route)$", callee) and re.match(
                r"(app|router|server|api|routes?|\w*Router)\b", callee
            ):
                return True
        # export const GET = wrapper(async (req) => ...)
        current = function.parent
        while current is not None and current.type in ("arguments", "call_expression"):
            current = current.parent
        if current is not None and current.type == "variable_declarator":
            declared = self.text(current.child_by_field_name("name"))
            if declared in HTTP_METHODS:
                return True
        return False

    def handler_of(self, node: Node) -> Node | None:
        for function in self.outer_functions(node):
            if self.is_handler(function):
                return function
        return None

    def operator_path(self) -> bool:
        return bool(re.search(
            r"(^|/)(scripts?|bin|tools|migrations?|seeds?|seed|cron|jobs|deploy\w*|ops|infra|cli|maintenance)(/|$)"
            r"|\.(sh|bash)$|(^|/)(seed|migrate)[\w.-]*\.(t|j)s$",
            self.name.lower(),
        ))

    def dev_path(self) -> bool:
        return bool(re.search(
            r"(^|/)(next|vite|webpack|babel|jest|vitest|playwright|tsup|rollup|eslint)\.config\.|(^|/)dev(/|$)",
            self.name.lower(),
        ))

    def origin(self, node: Node, labels: frozenset[str] = frozenset()) -> str:
        if self.dev_path():
            return "dev"
        if self.operator_path() and not any(l.startswith(USER_PREFIXES) for l in labels):
            return "operator"
        if labels and all(l.startswith("env:") or l == "literal" for l in labels):
            return "operator"
        text = ""
        for function in self.outer_functions(node)[-1:] or []:
            text = self.text(function)
        handler = self.handler_of(node)
        if handler is not None:
            text = self.text(handler)
        if text and re.search(r"(role|isAdmin|requireAdmin|permission)", text) and AUTHN.search(text):
            return "admin"
        if text and AUTHN.search(text):
            return "authenticated"
        if re.search(r"(^|/)(admin|backoffice)(/|-)", self.name.lower()):
            return "admin"
        return "public"

    # ---- bindings ------------------------------------------------------------
    def imports(self) -> dict[str, Binding]:
        if self._imports is not None:
            return self._imports
        result: dict[str, Binding] = {}
        for statement in self.root.named_children:
            if statement.type == "import_statement":
                source = statement.child_by_field_name("source")
                spec = self.text(source).strip("'\"`")
                for node in walk(statement):
                    if node.type == "import_specifier":
                        imported = self.text(node.child_by_field_name("name"))
                        alias = node.child_by_field_name("alias")
                        local = self.text(alias) if alias is not None else imported
                        result[local] = Binding("import", statement, source=spec, imported=imported, name=local)
                    elif node.type == "import_clause":
                        for child in node.named_children:
                            if child.type == "identifier":
                                local = self.text(child)
                                result[local] = Binding("import", statement, source=spec, imported="default", name=local)
                    elif node.type == "namespace_import":
                        for child in node.named_children:
                            if child.type == "identifier":
                                local = self.text(child)
                                result[local] = Binding("import", statement, source=spec, imported="*", name=local)
        for declarator in self.nodes("variable_declarator"):
            value = declarator.child_by_field_name("value")
            while value is not None and value.type == "await_expression" and value.named_children:
                value = value.named_children[0]
            if value is None or value.type != "call_expression":
                continue
            if self.text(value.child_by_field_name("function")) not in ("require", "import"):
                continue
            args = value.child_by_field_name("arguments")
            if args is None or not args.named_children or args.named_children[0].type != "string":
                continue
            spec = self.text(args.named_children[0]).strip("'\"`")
            name = declarator.child_by_field_name("name")
            if name is None:
                continue
            if name.type == "identifier":
                result[self.text(name)] = Binding("import", declarator, source=spec, imported="*", name=self.text(name))
            elif name.type == "object_pattern":
                for child in name.named_children:
                    if child.type == "shorthand_property_identifier_pattern":
                        local = self.text(child)
                        result[local] = Binding("import", declarator, source=spec, imported=local, name=local)
                    elif child.type == "pair_pattern":
                        imported = self.text(child.child_by_field_name("key"))
                        local = self.text(child.child_by_field_name("value"))
                        result[local] = Binding("import", declarator, source=spec, imported=imported, name=local)
        self._imports = result
        return result

    def _pattern_binds(self, pattern: Node, name: str, path: tuple[str, ...] = ()) -> tuple[str, ...] | None:
        if pattern.type in ("identifier", "shorthand_property_identifier_pattern"):
            return path if self.text(pattern) == name else None
        if pattern.type == "object_pattern":
            for child in pattern.named_children:
                if child.type == "shorthand_property_identifier_pattern" and self.text(child) == name:
                    return path + (name,)
                if child.type == "pair_pattern":
                    found = self._pattern_binds(child.child_by_field_name("value"), name, path + (
                        self.text(child.child_by_field_name("key")).strip("'\""),))
                    if found is not None:
                        return found
                if child.type == "object_assignment_pattern":
                    left = child.child_by_field_name("left")
                    if left is not None:
                        found = self._pattern_binds(left, name, path + (self.text(left),))
                        if found is not None:
                            return found
                if child.type == "rest_pattern" and child.named_children and self.text(child.named_children[0]) == name:
                    return path
            return None
        if pattern.type == "array_pattern":
            for index, child in enumerate(pattern.named_children):
                found = self._pattern_binds(child, name, path + (str(index),))
                if found is not None:
                    return found
            return None
        if pattern.type in ("assignment_pattern", "required_parameter", "optional_parameter"):
            inner = pattern.child_by_field_name("left") or pattern.child_by_field_name("pattern")
            return self._pattern_binds(inner, name, path) if inner is not None else None
        if pattern.type == "rest_pattern" and pattern.named_children:
            return self._pattern_binds(pattern.named_children[0], name, path)
        return None

    def resolve(self, identifier: Node) -> Binding | None:
        name = self.text(identifier)
        return self.resolve_name(name, identifier)

    def resolve_name(self, name: str, at: Node) -> Binding | None:
        current = at.parent
        while current is not None:
            if current.type in FUNCTIONS:
                for index, param in enumerate(self.parameters(current)):
                    path = self._pattern_binds(self.param_pattern(param), name)
                    if path is not None:
                        return Binding("param", param, path=path, index=index, function=current, name=name)
                own = current.child_by_field_name("name")
                if own is not None and self.text(own) == name and current.type != "method_definition":
                    return Binding("func", current, name=name)
            if current.type == "catch_clause":
                param = current.child_by_field_name("parameter")
                if param is not None and self.text(param) == name:
                    return Binding("decl", None, name=name)
            if current.type in ("for_in_statement", "for_of_statement"):
                left = current.child_by_field_name("left")
                if left is not None and self._pattern_binds(left, name) is not None:
                    return Binding("decl", current.child_by_field_name("right"), path=("*",), name=name)
            if current.type in ("statement_block", "program", "class_body", "switch_body", "for_statement"):
                found = self._declared_in(current, name, at)
                if found is not None:
                    return found
            current = current.parent
        binding = self.imports().get(name)
        return binding

    def _declared_in(self, scope: Node, name: str, at: Node) -> Binding | None:
        best: Binding | None = None
        for statement in scope.named_children:
            target = statement
            if statement.type == "export_statement":
                target = statement.child_by_field_name("declaration") or statement
            if target.type in ("function_declaration", "generator_function_declaration", "class_declaration"):
                own = target.child_by_field_name("name")
                if own is not None and self.text(own) == name:
                    return Binding("func", target, name=name)
            if target.type in ("lexical_declaration", "variable_declaration") and (
                statement.start_byte < at.start_byte or scope.type == "program"
            ):
                for declarator in target.named_children:
                    if declarator.type != "variable_declarator":
                        continue
                    pattern = declarator.child_by_field_name("name")
                    if pattern is None:
                        continue
                    path = self._pattern_binds(pattern, name)
                    if path is not None:
                        value = declarator.child_by_field_name("value")
                        if value is not None and value.type in ("arrow_function", "function_expression", "function"):
                            best = Binding("func", value, name=name)
                        else:
                            best = Binding("decl", value, path=path, name=name)
        return best

    def assignments(self, name: str, scope: Node | None) -> list[Node]:
        """Right-hand sides of plain assignments to `name` inside `scope`."""
        result: list[Node] = []
        for node in walk(scope if scope is not None else self.root):
            if node.type in ("assignment_expression", "augmented_assignment_expression"):
                left = node.child_by_field_name("left")
                if left is not None and left.type == "identifier" and self.text(left) == name:
                    right = node.child_by_field_name("right")
                    if right is not None:
                        result.append(right)
        return result

    def top_function(self, name: str) -> Node | None:
        binding = self._declared_in(self.root, name, self.root)
        if binding is not None and binding.kind == "func":
            return binding.node
        for statement in self.root.named_children:
            if statement.type == "export_statement":
                declaration = statement.child_by_field_name("declaration")
                if declaration is not None:
                    found = self._declared_in_single(declaration, name)
                    if found is not None:
                        return found
                value = statement.child_by_field_name("value")
                if name == "default" and value is not None:
                    if value.type in FUNCTIONS:
                        return value
                    if value.type == "identifier":
                        return self.top_function(self.text(value))
                if name == "default" and declaration is not None and declaration.type in FUNCTIONS:
                    return declaration
        if name == "default":
            for statement in self.root.named_children:
                if statement.type == "export_statement" and "default" in self.text(statement)[:20]:
                    for child in statement.named_children:
                        if child.type in FUNCTIONS:
                            return child
                        if child.type == "identifier":
                            return self.top_function(self.text(child))
        return None

    def _declared_in_single(self, declaration: Node, name: str) -> Node | None:
        if declaration.type in FUNCTIONS:
            own = declaration.child_by_field_name("name")
            if own is not None and self.text(own) == name:
                return declaration
        if declaration.type in ("lexical_declaration", "variable_declaration"):
            for declarator in declaration.named_children:
                if declarator.type == "variable_declarator" and self.text(declarator.child_by_field_name("name")) == name:
                    value = declarator.child_by_field_name("value")
                    if value is not None and value.type in FUNCTIONS:
                        return value
        return None

    def const_object(self, name: str) -> Node | None:
        binding = self._declared_in(self.root, name, self.root)
        if binding is not None and binding.kind == "decl" and binding.node is not None:
            node = strip(binding.node)
            if node.type == "object":
                return node
        return None

    # ---- call resolution ------------------------------------------------------------
    def callee(self, call: Node) -> Node | None:
        return call.child_by_field_name("function")

    def callee_text(self, call: Node) -> str:
        return self.text(self.callee(call))

    def callee_name(self, call: Node) -> str:
        function = self.callee(call)
        if function is None:
            return ""
        if function.type == "member_expression":
            return self.text(function.child_by_field_name("property"))
        return self.text(function).split(".")[-1]

    def args(self, call: Node) -> list[Node]:
        arguments = call.child_by_field_name("arguments")
        if arguments is None:
            return []
        if arguments.type == "template_string":
            return [arguments]
        return [a for a in arguments.named_children if a.type != "comment"]

    def resolve_function(self, callee: Node | None) -> tuple["Module", Node] | None:
        """The declaration of a called function, in this file or a relative/local import."""
        if callee is None:
            return None
        callee = strip(callee)
        if callee.type in FUNCTIONS:
            return self, callee
        if callee.type == "identifier":
            binding = self.resolve(callee)
            if binding is None:
                return None
            if binding.kind == "func" and binding.node is not None:
                return self, binding.node
            if binding.kind == "decl" and binding.node is not None and not binding.path:
                value = strip(binding.node)
                if value.type in FUNCTIONS:
                    return self, value
                if value.type == "identifier" and value is not callee:
                    return self.resolve_function(value)
            if binding.kind == "import":
                module = self.project.import_module(self, binding.source)
                if module is None:
                    return None
                target = module.top_function(binding.imported if binding.imported != "*" else "default")
                return (module, target) if target is not None else None
            return None
        if callee.type == "member_expression":
            obj = callee.child_by_field_name("object")
            prop = self.text(callee.child_by_field_name("property"))
            if obj is not None and obj.type == "identifier":
                binding = self.resolve(obj)
                if binding is not None and binding.kind == "import":
                    module = self.project.import_module(self, binding.source)
                    if module is not None:
                        target = module.top_function(prop)
                        if target is not None:
                            return module, target
                        exported = module.const_object(binding.imported) if binding.imported not in ("*", "default") else None
                        if exported is not None:
                            method = module.object_method(exported, prop)
                            if method is not None:
                                return module, method
                if binding is not None and binding.kind == "decl" and binding.node is not None:
                    value = strip(binding.node)
                    if value.type == "object":
                        method = self.object_method(value, prop)
                        if method is not None:
                            return self, method
            if obj is not None and obj.type == "this":
                for method in self.nodes("method_definition"):
                    if self.text(method.child_by_field_name("name")) == prop:
                        return self, method
        return None

    def object_method(self, obj: Node, prop: str) -> Node | None:
        for child in obj.named_children:
            if child.type == "pair" and self.text(child.child_by_field_name("key")).strip("'\"") == prop:
                value = strip(child.child_by_field_name("value"))
                if value is not None and value.type in FUNCTIONS:
                    return value
            if child.type == "method_definition" and self.text(child.child_by_field_name("name")) == prop:
                return child
        return None

    def calls(self) -> list[Node]:
        if self._calls is None:
            self._calls = self.nodes("call_expression", "new_expression")
        return self._calls

    def callers(self, function: Node) -> list[tuple["Module", Node]]:
        """Call sites of a function in this file and in files that import it."""
        name = self.function_name(function)
        if not name:
            return []
        result: list[tuple[Module, Node]] = []
        for call in self.calls():
            if call.type != "call_expression":
                continue
            resolved = self.resolve_function(self.callee(call))
            if resolved is not None and resolved[1] == function:
                result.append((self, call))
        for module in self.project.importers(self):
            for call in module.calls():
                if call.type != "call_expression" or name not in module.callee_text(call):
                    continue
                resolved = module.resolve_function(module.callee(call))
                if resolved is not None and resolved[1] == function:
                    result.append((module, call))
        return result

    def enclosing_statement_text(self, node: Node) -> str:
        current = node
        while current.parent is not None and not current.type.endswith("statement") and current.type not in (
            "lexical_declaration", "variable_declaration"
        ):
            current = current.parent
        return self.text(current)


def strip(node: Node | None) -> Node | None:
    while node is not None and node.type in (
        "parenthesized_expression", "await_expression", "as_expression", "satisfies_expression",
        "non_null_expression", "type_assertion",
    ):
        inner = [c for c in node.named_children if c.type not in ("type_annotation", "predefined_type", "type_identifier",
                                                                    "generic_type", "object_type", "union_type")]
        if not inner:
            return node
        node = inner[0]
    return node


def literal_string(module: Module, node: Node | None) -> str | None:
    node = strip(node)
    if node is None:
        return None
    if node.type == "string":
        return module.text(node)[1:-1]
    if node.type == "template_string" and not any(c.type == "template_substitution" for c in node.named_children):
        return module.text(node)[1:-1]
    return None


def string_value(module: Module, node: Node | None, depth: int = 0) -> str | None:
    """A literal string, following const identifiers and member lookups of const objects."""
    node = strip(node)
    if node is None or depth > 4:
        return None
    value = literal_string(module, node)
    if value is not None:
        return value
    if node.type == "identifier":
        binding = module.resolve(node)
        if binding is not None and binding.kind == "decl" and binding.node is not None and not binding.path:
            return string_value(module, binding.node, depth + 1)
        if binding is not None and binding.kind == "import":
            other = module.project.import_module(module, binding.source)
            if other is not None:
                found = other._declared_in(other.root, binding.imported, other.root)
                if found is not None and found.kind == "decl" and found.node is not None:
                    return string_value(other, found.node, depth + 1)
    if node.type == "member_expression":
        obj = node.child_by_field_name("object")
        prop = module.text(node.child_by_field_name("property"))
        if obj is not None and obj.type == "identifier":
            target = module.const_object(module.text(obj))
            if target is not None:
                for child in target.named_children:
                    if child.type == "pair" and module.text(child.child_by_field_name("key")).strip("'\"") == prop:
                        return string_value(module, child.child_by_field_name("value"), depth + 1)
    if node.type == "binary_expression" and module.text(node.child_by_field_name("operator")) == "+":
        left = string_value(module, node.child_by_field_name("left"), depth + 1)
        right = string_value(module, node.child_by_field_name("right"), depth + 1)
        if left is not None and right is not None:
            return left + right
    return None


def string_variants(module: Module, node: Node | None, depth: int = 0) -> list[str]:
    """Possible static texts of a string expression; unknown parts become an empty string."""
    node = strip(node)
    if node is None or depth > 5:
        return [""]
    if node.type == "string":
        return [module.text(node)[1:-1]]
    if node.type == "template_string":
        variants = [""]
        for child in node.children:
            if child.type == "template_substitution":
                inner = child.named_children[0] if child.named_children else None
                options = string_variants(module, inner, depth + 1)[:4]
                variants = [v + o for v in variants for o in options][:16]
            elif child.type not in ("`",):
                variants = [v + module.text(child) for v in variants]
        return variants
    if node.type == "ternary_expression":
        return (string_variants(module, node.child_by_field_name("consequence"), depth + 1)
                + string_variants(module, node.child_by_field_name("alternative"), depth + 1))[:16]
    if node.type == "binary_expression":
        op = module.text(node.child_by_field_name("operator"))
        left = string_variants(module, node.child_by_field_name("left"), depth + 1)
        right = string_variants(module, node.child_by_field_name("right"), depth + 1)
        if op == "+":
            return [l + r for l in left[:4] for r in right[:4]]
        if op in ("||", "??", "&&"):
            return (left + right)[:16]
    if node.type == "identifier":
        binding = module.resolve(node)
        if binding is not None and binding.kind == "decl" and binding.node is not None and not binding.path:
            return string_variants(module, binding.node, depth + 1)
    if node.type == "array":
        joined = [" ".join(string_variants(module, c, depth + 1)[0] for c in node.named_children)]
        return joined
    if node.type == "call_expression":
        function = module.callee(node)
        if function is not None and function.type == "member_expression" and module.text(
            function.child_by_field_name("property")
        ) in ("join", "trim", "concat", "replace"):
            return string_variants(module, function.child_by_field_name("object"), depth + 1)
    value = string_value(module, node, depth + 1)
    return [value] if value is not None else [""]


class Project:
    """The files of one scan; resolves relative and root-alias imports between them."""

    def __init__(self, names: frozenset[str] | set[str], loader: Callable[[str], bytes | None]):
        self.names = frozenset(names)
        self._loader = loader
        self._modules: dict[str, Module | None] = {}
        self._importers: dict[str, list[Module]] | None = None

    def module(self, name: str) -> Module | None:
        if name not in self._modules:
            data = self._loader(name) if name in self.names else None
            module = None
            if data is not None:
                try:
                    module = Module(self, name, data)
                except (ValueError, UnicodeError, RecursionError):
                    module = None
            self._modules[name] = module
        return self._modules[name]

    def _candidates(self, base: PurePosixPath) -> Iterator[str]:
        text = str(base)
        yield text
        for suffix in JS_SUFFIXES:
            yield text + suffix
        for suffix in JS_SUFFIXES:
            yield f"{text}/index{suffix}"
        stem = re.sub(r"\.(js|mjs|cjs|jsx)$", "", text)
        if stem != text:
            for suffix in (".ts", ".tsx", ".mts", ".cts"):
                yield stem + suffix

    def resolve_spec(self, importer: Module, spec: str) -> str | None:
        parts: list[PurePosixPath] = []
        parent = importer.path.parent
        if spec.startswith("."):
            parts.append(PurePosixPath(_normalize(parent / spec)))
        elif spec.startswith(("@/", "~/", "#/", "src/")):
            rest = spec.split("/", 1)[1] if not spec.startswith("src/") else spec[4:]
            ancestor = parent
            while True:
                parts.append(PurePosixPath(_normalize(ancestor / "src" / rest)))
                parts.append(PurePosixPath(_normalize(ancestor / rest)))
                if ancestor == ancestor.parent or str(ancestor) in ("", "."):
                    break
                ancestor = ancestor.parent
        else:
            return None
        for base in parts:
            for candidate in self._candidates(base):
                if candidate in self.names:
                    return candidate
        return None

    def import_module(self, importer: Module, spec: str) -> Module | None:
        name = self.resolve_spec(importer, spec)
        return self.module(name) if name is not None else None

    def importers(self, target: Module) -> list[Module]:
        if self._importers is None:
            self._importers = {}
            for name in sorted(self.names):
                if not name.lower().endswith(JS_SUFFIXES):
                    continue
                module = self.module(name)
                if module is None:
                    continue
                for binding in module.imports().values():
                    resolved = self.resolve_spec(module, binding.source)
                    if resolved is not None:
                        bucket = self._importers.setdefault(resolved, [])
                        if module not in bucket:
                            bucket.append(module)
        return self._importers.get(target.name, [])


def _normalize(path: PurePosixPath) -> str:
    result: list[str] = []
    for part in path.parts:
        if part == "..":
            if result:
                result.pop()
        elif part not in (".", ""):
            result.append(part)
    return "/".join(result)


# ---- provenance ---------------------------------------------------------------------

_HEADERS = re.compile(r"(^|\.)(headers|headersList|requestHeaders|reqHeaders|hdrs)(\(\))?$|^headers\(\)$", re.I)
_COOKIES = re.compile(r"(^|\.)(cookies|cookieStore|cookieJar|jar)(\(\))?$|^cookies\(\)$", re.I)
_BODY_CALL = re.compile(r"^(json|formData|text|body)$")
_REQUEST = re.compile(r"^(req|request|r|ctx\.request|event|c\.req|context\.request)$")
_ESCAPE = re.compile(r"escape|encode|sanitiz|purify|htmlEncode|xss|stripTags|clean", re.I)
_CLAMP = re.compile(r"^(min|clamp|bound|cap|limit\w*|sanitizeLimit|normalize(Limit|Page\w*))$", re.I)
_DECODE_CLAIMS = re.compile(r"^(decode|jwtDecode|decodeJwt|jwt_decode|decodeToken|decodeJWT|parseJwt|decodeProtectedHeader)$")
_IDP_CLAIMS = re.compile(r"^(verifyIdToken|verifySessionCookie|getUser|getUserByEmail|getProfile|userinfo|userInfo|fetchUserInfo|getTokenInfo|verifyIdTokenAsync)$")
_VERIFY_CLAIMS = re.compile(r"^(verify|jwtVerify|verifyToken|verifyJwt|verifyJWT|verifyAccessToken)$")
_RANDOM_SECURE = re.compile(r"randomBytes|randomUUID|getRandomValues|nanoid|uuid|randomInt|generateSecret|crypto")


class Provenance:
    """Computes label sets describing where an expression's value comes from."""

    def __init__(self, module: Module):
        self.module = module
        self._memo: dict[tuple, frozenset[str]] = {}

    def of(self, node: Node | None, env: dict[str, frozenset[str]] | None = None, depth: int = 0) -> frozenset[str]:
        if node is None:
            return frozenset()
        memo_key = (key(node), tuple(sorted((k, tuple(sorted(v))) for k, v in (env or {}).items())))
        if memo_key in self._memo:
            return self._memo[memo_key]
        if depth > _MAX_DEPTH:
            return frozenset({"unknown"})
        self._memo[memo_key] = frozenset({"unknown"})
        result = self._of(node, env or {}, depth)
        self._memo[memo_key] = result
        return result

    def _source(self, node: Node) -> frozenset[str] | None:
        m = self.module
        if node.type == "call_expression":
            function = m.callee(node)
            name = m.callee_name(node)
            args = m.args(node)
            if function is not None and function.type == "member_expression":
                receiver = strip(function.child_by_field_name("object"))
                receiver_text = m.text(receiver)
                if name in ("get", "getAll", "has") and args:
                    key_text = string_value(m, args[0])
                    if _HEADERS.search(receiver_text) or self._resolves_to(receiver, _HEADERS):
                        return frozenset({f"header:{(key_text or '?').lower()}"})
                    if _COOKIES.search(receiver_text) or self._resolves_to(receiver, _COOKIES):
                        return frozenset({f"cookie:{(key_text or '?').lower()}"})
                    if re.search(r"searchParams$|query$|params$|URLSearchParams", receiver_text) or self._resolves_to(
                        receiver, re.compile(r"searchParams|URLSearchParams|query")
                    ):
                        return frozenset({f"query:{key_text or '?'}"})
                    if re.search(r"form(Data)?$", receiver_text, re.I) or self._resolves_to(receiver, re.compile(r"formData\(")):
                        return frozenset({f"body:{key_text or '?'}"})
                if name in ("header", "get", "getHeader") and args and re.match(r"^(req|request|ctx|c\.req)$", receiver_text):
                    key_text = string_value(m, args[0])
                    return frozenset({f"header:{(key_text or '?').lower()}"})
                if _BODY_CALL.match(name) and (_REQUEST.match(receiver_text) or self._is_request(receiver)):
                    return frozenset({"body"})
                if name == "random" and receiver_text == "Math":
                    return frozenset({"random:math"})
            if _DECODE_CLAIMS.match(name):
                return frozenset({"claims:unverified"})
            if _IDP_CLAIMS.match(name):
                return frozenset({"claims:idp"})
            if _VERIFY_CLAIMS.match(name) and ("jwt" in m.callee_text(node).lower() or name != "verify" or len(args) >= 2):
                return frozenset({"claims:verified"})
            if _RANDOM_SECURE.search(m.callee_text(node)):
                return frozenset({"random:secure"})
            if name == "cookies" or name == "headers":
                return frozenset({"request-object"})
        if node.type in ("member_expression", "subscript_expression"):
            obj = strip(node.child_by_field_name("object"))
            obj_text = m.text(obj)
            prop = m.text(node.child_by_field_name("property")) if node.type == "member_expression" else (
                string_value(m, node.child_by_field_name("index")) or "?"
            )
            if obj_text == "process.env" or obj_text.endswith("import.meta.env"):
                return frozenset({f"env:{prop}"})
            if _HEADERS.search(obj_text) and re.search(r"(req|request|ctx|event)", obj_text):
                return frozenset({f"header:{prop.lower()}"})
            if re.search(r"(^|\.)cookies$", obj_text) and re.search(r"(req|request|ctx)", obj_text):
                return frozenset({f"cookie:{prop.lower()}"})
            if obj_text == "document" and prop == "cookie":
                return frozenset({"cookie:?"})
            if obj is not None and (_REQUEST.match(obj_text) or self._is_request(obj)):
                if prop in ("body",):
                    return frozenset({"body"})
                if prop in ("query", "params", "searchParams", "nextUrl", "url"):
                    return frozenset({"query"})
                if prop == "headers":
                    return frozenset({"request-headers"})
                if prop == "cookies":
                    return frozenset({"request-cookies"})
                if prop in ("ip", "socket", "connection"):
                    return frozenset({"platform-ip"})
        return None

    def _resolves_to(self, node: Node | None, pattern: re.Pattern[str]) -> bool:
        node = strip(node)
        if node is None or node.type != "identifier":
            return False
        binding = self.module.resolve(node)
        if binding is None or binding.node is None:
            return False
        if binding.kind == "decl":
            value = strip(binding.node) or binding.node
            return bool(pattern.search(self.module.text(value)) or pattern.search(self.module.text(binding.node)))
        return False

    def _is_request(self, node: Node | None) -> bool:
        node = strip(node)
        if node is None or node.type != "identifier":
            return False
        binding = self.module.resolve(node)
        if binding is None or binding.kind != "param" or binding.function is None:
            return False
        m = self.module
        param = binding.node
        type_text = m.text(param.child_by_field_name("type")) if param is not None else ""
        if re.search(r"Request|IncomingMessage|NextApiRequest|Context", type_text):
            return True
        return binding.index == 0 and m.is_handler(binding.function)

    def _of(self, node: Node, env: dict[str, frozenset[str]], depth: int) -> frozenset[str]:
        m = self.module
        node = strip(node) or node
        source = self._source(node)
        if source is not None:
            if node.type in ("member_expression", "subscript_expression") and source & {"request-headers", "request-cookies"}:
                return source
            return source
        kind = node.type
        if kind in ("string", "number", "true", "false", "null", "undefined", "regex"):
            return frozenset({"literal"})
        if kind == "template_string":
            result: set[str] = set()
            for child in node.named_children:
                if child.type == "template_substitution" and child.named_children:
                    result |= self.of(child.named_children[0], env, depth + 1)
            return frozenset(result or {"literal"})
        if kind == "identifier":
            name = m.text(node)
            if name in env:
                return env[name]
            if name == "undefined":
                return frozenset({"literal"})
            binding = m.resolve(node)
            if binding is None:
                return frozenset({"unknown"})
            if binding.kind == "param":
                labels = {f"param:{name}"}
                if binding.function is not None and m.use_server and m.is_exported(binding.function):
                    labels.add("body")
                if binding.function is not None and binding.index == 1 and m.is_handler(binding.function):
                    labels.add("query")
                if binding.function is not None and binding.index == 0 and m.is_handler(binding.function):
                    labels.add("request-object")
                return frozenset(labels)
            if binding.kind == "decl":
                result = set(self.of(binding.node, env, depth + 1)) if binding.node is not None else {"unknown"}
                scope = m.enclosing_function(node)
                for right in m.assignments(name, scope):
                    if right.start_byte < node.start_byte:
                        result |= self.of(right, env, depth + 1)
                return frozenset(result)
            if binding.kind == "import":
                return frozenset({f"import:{binding.source}"})
            return frozenset({"function"})
        if kind in ("member_expression", "subscript_expression"):
            obj = node.child_by_field_name("object")
            labels = self.of(obj, env, depth + 1)
            if "request-headers" in labels or "request-cookies" in labels:
                prop = m.text(node.child_by_field_name("property")) if kind == "member_expression" else (
                    string_value(m, node.child_by_field_name("index")) or "?"
                )
                prefix = "header" if "request-headers" in labels else "cookie"
                return frozenset({f"{prefix}:{prop.lower()}"})
            if kind == "member_expression" and m.text(node.child_by_field_name("property")) == "length":
                return frozenset({"number"})
            return labels
        if kind == "call_expression":
            function = m.callee(node)
            name = m.callee_name(node)
            args = m.args(node)
            if _ESCAPE.search(name):
                return frozenset({"escaped"})
            if name in ("min",) and m.callee_text(node) == "Math.min":
                return frozenset({"clamped"})
            if _CLAMP.match(name) and name != "limit":
                return frozenset({"clamped"})
            resolved = m.resolve_function(function)
            if resolved is not None and depth < _MAX_DEPTH - 2:
                module, target = resolved
                bound: dict[str, frozenset[str]] = {}
                for index, param in enumerate(module.parameters(target)):
                    pattern = module.param_pattern(param)
                    if index < len(args):
                        value = self.of(args[index], env, depth + 1)
                    else:
                        value = frozenset({"literal"})
                    if pattern.type == "identifier":
                        bound[module.text(pattern)] = value
                    else:
                        for child in walk(pattern):
                            if child.type in ("identifier", "shorthand_property_identifier_pattern"):
                                bound[module.text(child)] = value
                other = self if module is m else Provenance(module)
                result: set[str] = set()
                for expression in module.returns(target):
                    result |= other.of(expression, bound, depth + 1)
                return frozenset(result or {"literal"})
            result = set()
            if function is not None and function.type == "member_expression":
                result |= self.of(function.child_by_field_name("object"), env, depth + 1)
            for arg in args:
                result |= self.of(arg, env, depth + 1)
            if name in ("parseInt", "Number", "parseFloat") and not result - {"literal"}:
                return frozenset({"literal"})
            return frozenset(result or {"unknown"})
        if kind == "new_expression":
            result = set()
            for arg in m.args(node):
                result |= self.of(arg, env, depth + 1)
            return frozenset(result or {"unknown"})
        if kind == "binary_expression":
            op = m.text(node.child_by_field_name("operator"))
            if op in ("===", "!==", "==", "!=", "<", ">", "<=", ">=", "instanceof", "in"):
                return frozenset({"boolean"})
            return self.of(node.child_by_field_name("left"), env, depth + 1) | self.of(
                node.child_by_field_name("right"), env, depth + 1)
        if kind == "ternary_expression":
            return self.of(node.child_by_field_name("consequence"), env, depth + 1) | self.of(
                node.child_by_field_name("alternative"), env, depth + 1)
        if kind in ("object", "array"):
            result = set()
            for child in node.named_children:
                value = child.child_by_field_name("value") if child.type == "pair" else child
                result |= self.of(value, env, depth + 1)
            return frozenset(result or {"literal"})
        if kind in ("unary_expression",):
            return frozenset({"boolean"})
        if kind == "shorthand_property_identifier":
            return self.of_name(m.text(node), node, env, depth)
        if kind in ("spread_element",) and node.named_children:
            return self.of(node.named_children[0], env, depth + 1)
        return frozenset({"unknown"})

    def of_name(self, name: str, at: Node, env: dict[str, frozenset[str]], depth: int) -> frozenset[str]:
        if name in env:
            return env[name]
        binding = self.module.resolve_name(name, at)
        if binding is not None and binding.kind == "decl" and binding.node is not None:
            return self.of(binding.node, env, depth + 1)
        if binding is not None and binding.kind == "param":
            return frozenset({f"param:{name}"})
        return frozenset({"unknown"})


def user_controlled(labels: frozenset[str]) -> bool:
    return any(label.startswith(USER_PREFIXES) for label in labels)


def source_label(labels: frozenset[str], default: str = "unknown") -> str:
    order = ("header:", "cookie:", "body", "query", "claims:", "param:", "env:", "random:")
    for prefix in order:
        for label in sorted(labels):
            if label.startswith(prefix):
                return _safe_label(label)
    return default


def _safe_label(label: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._:/@+~-]", "-", label)[:120].strip("-")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = "v" + cleaned
    return cleaned


safe_label = _safe_label
