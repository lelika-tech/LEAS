"""Same-file analysis of overlapping, unbounded JavaScript regex repetitions.

The regex parser deliberately supports a subset of ECMAScript syntax. Unsupported
patterns are returned separately so callers cannot mistake them for clean results.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

from tree_sitter import Language, Node, Parser
import tree_sitter_typescript

_LIMIT = 0x110000
_ALL = (1 << _LIMIT) - 1
_DIGIT = ((1 << 10) - 1) << ord("0")
_LOWER = ((1 << 26) - 1) << ord("a")
_UPPER = ((1 << 26) - 1) << ord("A")
_WORD = _DIGIT | _LOWER | _UPPER | (1 << ord("_"))
_SPACE = sum(1 << c for c in (
    0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0, 0x1680,
    *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF,
))
_LINE_END = sum(1 << c for c in (0x0A, 0x0D, 0x2028, 0x2029))
_CATEGORIES = {"d": _DIGIT, "w": _WORD, "s": _SPACE}


class UnsupportedRegex(ValueError):
    """The pattern cannot be interpreted safely by this analyzer."""


@dataclass(frozen=True)
class _Expression:
    nullable: bool
    first: tuple[int, ...] = ()
    last: tuple[int, ...] = ()
    overlap: bool = False
    character: int | None = None


def _intersects(left: tuple[int, ...], right: tuple[int, ...]) -> bool:
    return any(a & b for a in left for b in right)


def _sequence(items: list[_Expression]) -> _Expression:
    nullable = True
    first: tuple[int, ...] = ()
    last: tuple[int, ...] = ()
    overlap = False
    for item in items:
        overlap |= item.overlap or _intersects(last, item.first)
        if nullable:
            first += item.first
        last = last + item.last if item.nullable else item.last
        nullable &= item.nullable
    character = items[0].character if len(items) == 1 else None
    return _Expression(nullable, first, last, overlap, character)


def _alternate(items: list[_Expression]) -> _Expression:
    characters = [item.character for item in items]
    character = None if any(item is None for item in characters) else 0
    if character is not None:
        for item in characters:
            assert item is not None
            character |= item
    return _Expression(
        any(item.nullable for item in items),
        tuple(value for item in items for value in item.first),
        tuple(value for item in items for value in item.last),
        any(item.overlap for item in items),
        character,
    )


def _repeat(item: _Expression, minimum: int, maximum: int | None) -> _Expression:
    if maximum == 0:
        return _Expression(True)
    if maximum is None and item.character is not None:
        first = last = (item.character,)
    else:
        first, last = item.first, item.last
    overlap = item.overlap or (maximum != 1 and _intersects(item.last, item.first))
    return _Expression(minimum == 0 or item.nullable, first, last, overlap)


class _RegexParser:
    def __init__(self, pattern: str, flags: str) -> None:
        if len(pattern) > 4096 or ("i" in flags and "u" in flags) or "v" in flags:
            raise UnsupportedRegex("pattern length or Unicode case folding")
        self.pattern = pattern
        self.flags = flags
        self.index = 0
        self.depth = 0
        self.repetitions = 0

    def _peek(self) -> str:
        return self.pattern[self.index:self.index + 1]

    def _take(self) -> str:
        char = self._peek()
        if not char:
            raise UnsupportedRegex("truncated regex")
        self.index += 1
        return char

    def _fold(self, mask: int) -> int:
        if "i" in self.flags:
            mask |= (mask & _LOWER) >> 32
            mask |= (mask & _UPPER) << 32
        return mask

    def _escape(self, in_class: bool) -> int | None:
        char = self._take()
        lower = char.lower()
        if lower in _CATEGORIES:
            mask = _CATEGORIES[lower]
            return _ALL ^ mask if char.isupper() else mask
        if not in_class and char in "bB":
            return None
        if char.isdigit() or char in "pPk":
            raise UnsupportedRegex("backreference or Unicode property")
        if char in "xu":
            size = 2 if char == "x" else 4
            text = self.pattern[self.index:self.index + size]
            if len(text) != size or any(c not in "0123456789abcdefABCDEF" for c in text):
                raise UnsupportedRegex("Unicode escape")
            self.index += size
            return 1 << int(text, 16)
        value = {"n": "\n", "r": "\r", "t": "\t", "f": "\f", "v": "\v", "b": "\b"}.get(char, char)
        return 1 << ord(value)

    def _class_atom(self) -> tuple[int, int | None]:
        char = self._take()
        mask = self._escape(True) if char == "\\" else 1 << ord(char)
        assert mask is not None
        code = mask.bit_length() - 1 if mask and mask & (mask - 1) == 0 else None
        return mask, code

    def _class(self) -> int:
        negate = self._peek() == "^"
        if negate:
            self.index += 1
        mask = 0
        while self._peek() and self._peek() != "]":
            part, start = self._class_atom()
            if self._peek() == "-" and self.pattern[self.index + 1:self.index + 2] not in ("", "]"):
                self.index += 1
                _, end = self._class_atom()
                if start is None or end is None or start > end:
                    raise UnsupportedRegex("character class range")
                part = ((1 << (end - start + 1)) - 1) << start
            mask |= part
        if self._take() != "]":
            raise UnsupportedRegex("character class")
        mask = self._fold(mask)
        return _ALL ^ mask if negate else mask

    def _atom(self) -> _Expression:
        char = self._take()
        if char == "(":
            self.depth += 1
            if self.depth > 64:
                raise UnsupportedRegex("group depth")
            if self._peek() == "?":
                self.index += 1
                if self._take() != ":":
                    raise UnsupportedRegex("lookaround or special group")
            inner = self._expression()
            if self._take() != ")":
                raise UnsupportedRegex("unclosed group")
            self.depth -= 1
            return inner
        if char == "[":
            return _Expression(False, character=self._class())
        if char == "\\":
            mask = self._escape(False)
            return _Expression(True) if mask is None else _Expression(False, character=self._fold(mask))
        if char in "^$":
            return _Expression(True)
        if char == ".":
            return _Expression(False, character=_ALL if "s" in self.flags else _ALL ^ _LINE_END)
        if char in "*+?{}":
            raise UnsupportedRegex("unexpected quantifier")
        return _Expression(False, character=self._fold(1 << ord(char)))

    def _quantified(self) -> _Expression:
        item = self._atom()
        token = self._peek()
        minimum, maximum = 1, 1
        if token in ("*", "+", "?"):
            self.index += 1
            minimum, maximum = {"*": (0, None), "+": (1, None), "?": (0, 1)}[token]
        elif token == "{":
            end = self.pattern.find("}", self.index + 1)
            if end < 0:
                raise UnsupportedRegex("unclosed quantifier")
            parts = self.pattern[self.index + 1:end].split(",")
            if len(parts) > 2 or not parts[0].isdigit() or (len(parts) == 2 and parts[1] and not parts[1].isdigit()):
                raise UnsupportedRegex("quantifier")
            minimum = int(parts[0])
            maximum = minimum if len(parts) == 1 else int(parts[1]) if parts[1] else None
            if maximum is not None and maximum < minimum:
                raise UnsupportedRegex("quantifier range")
            self.index = end + 1
        if maximum is None:
            self.repetitions += 1
            if self.repetitions > 64:
                raise UnsupportedRegex("too many unbounded repetitions")
        if (minimum, maximum) != (1, 1) and self._peek() == "?":
            self.index += 1
        return item if (minimum, maximum) == (1, 1) else _repeat(item, minimum, maximum)

    def _expression(self) -> _Expression:
        branches: list[_Expression] = []
        current: list[_Expression] = []
        while self._peek() and self._peek() != ")":
            if self._peek() == "|":
                self.index += 1
                branches.append(_sequence(current))
                current = []
            else:
                current.append(self._quantified())
        branches.append(_sequence(current))
        return _alternate(branches) if len(branches) > 1 else branches[0]

    def analyze(self) -> bool:
        result = self._expression()
        if self.index != len(self.pattern):
            raise UnsupportedRegex("unexpected closing group")
        return result.overlap


@lru_cache(maxsize=1024)
def overlapping_repetitions(pattern: str, flags: str = "") -> bool:
    return _RegexParser(pattern, flags).analyze()


@dataclass(frozen=True)
class RegexAnalysis:
    findings: tuple[tuple[int, int], ...]
    unsupported: int


def _walk(node: Node):
    yield node
    for child in node.named_children:
        yield from _walk(child)


def _text(data: bytes, node: Node) -> str:
    return data[node.start_byte:node.end_byte].decode("utf-8")


def _literal(node: Node) -> bool:
    if node.type in ("string", "number", "true", "false", "null", "undefined"):
        return True
    if node.type == "template_string":
        return all(child.type != "template_substitution" for child in node.named_children)
    if node.type in ("parenthesized_expression", "binary_expression"):
        return bool(node.named_children) and all(_literal(child) for child in node.named_children)
    return False


def _constant_value(data: bytes, node: Node) -> Node | None:
    if node.type != "identifier":
        return None
    name = _text(data, node)
    ancestor = node.parent
    while ancestor is not None:
        if ancestor.type in ("function_declaration", "function_expression", "arrow_function", "method_definition"):
            parameters = ancestor.child_by_field_name("parameters") or ancestor.child_by_field_name("parameter")
            if parameters is not None and any(
                candidate.type == "identifier" and _text(data, candidate) == name
                for candidate in _walk(parameters)
            ):
                return None
        if ancestor.type in ("statement_block", "program"):
            for statement in ancestor.named_children:
                if statement.start_byte >= node.start_byte or statement.type != "lexical_declaration":
                    continue
                if not _text(data, statement).lstrip().startswith("const "):
                    continue
                for candidate in statement.named_children:
                    variable = candidate.child_by_field_name("name")
                    if variable is not None and variable.type == "identifier" and _text(data, variable) == name:
                        return candidate.child_by_field_name("value")
        ancestor = ancestor.parent
    return None


def _fixed_input(data: bytes, node: Node) -> bool:
    if _literal(node):
        return True
    value = _constant_value(data, node)
    return value is not None and _literal(value)


def _child_process(data: bytes, node: Node) -> bool:
    value = _constant_value(data, node) if node.type == "identifier" else node
    if value is None or value.type != "call_expression":
        return False
    function = value.child_by_field_name("function")
    arguments = value.child_by_field_name("arguments")
    if function is None or _text(data, function) != "require" or arguments is None:
        return False
    args = arguments.named_children
    if len(args) != 1 or args[0].type != "string":
        return False
    return _text(data, args[0])[1:-1] in ("child_process", "node:child_process")


def analyze(path: str, data: bytes) -> RegexAnalysis:
    if len(data) > 1024 * 1024:
        raise ValueError("file exceeds the semantic analyzer size limit")
    language = tree_sitter_typescript.language_tsx() if path.lower().endswith(
        (".js", ".jsx", ".mjs", ".cjs", ".tsx")
    ) else (
        tree_sitter_typescript.language_typescript()
    )
    root = Parser(Language(language)).parse(data).root_node
    if root.has_error:
        raise ValueError("JavaScript or TypeScript syntax could not be fully parsed")
    findings: list[tuple[int, int]] = []
    unsupported = 0
    for call in _walk(root):
        if call.type != "call_expression":
            continue
        function = call.child_by_field_name("function")
        arguments = call.child_by_field_name("arguments")
        if function is None or arguments is None or function.type != "member_expression":
            continue
        receiver = function.child_by_field_name("object")
        prop = function.child_by_field_name("property")
        if receiver is None or prop is None:
            continue
        method = _text(data, prop)
        args = arguments.named_children
        if method in ("test", "exec") and args:
            if method == "exec" and _child_process(data, receiver):
                continue
            regex, subject = receiver, args[0]
        elif method in ("match", "matchAll", "search", "replace", "replaceAll", "split") and args:
            regex, subject = args[0], receiver
        else:
            continue
        if _fixed_input(data, subject):
            continue
        if regex.type != "regex":
            value = _constant_value(data, regex)
            if value is not None and value.type == "regex":
                regex = value
            else:
                literal_string = _literal(regex) or (value is not None and _literal(value))
                if method in ("test", "exec", "match", "matchAll", "search") or not literal_string:
                    unsupported += 1
                continue
        pattern = regex.child_by_field_name("pattern")
        if pattern is None:
            unsupported += 1
            continue
        raw = _text(data, regex)
        flags = raw[raw.rfind("/") + 1:]
        try:
            if overlapping_repetitions(_text(data, pattern), flags):
                findings.append((subject.start_point.row + 1, subject.start_point.column + 1))
        except UnsupportedRegex:
            unsupported += 1
    return RegexAnalysis(tuple(findings), unsupported)
