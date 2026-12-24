"""Rule E3's binding check (#509, #883): a local named after a gated TYPE.

E3's arm 3 (`rules/e3.py`'s `initializer_is_gated`) accepts the bare token
`String` or `Detail` as a DECLARATION's type position. It reads text, so it
cannot tell that position from a VALUE spelled the same way, and Rust lets a
local take a type's name (`non_snake_case` is a warning, not an error):

    #[allow(non_snake_case)]
    let String = leak_a_runtime_string();
    Err::Boom { detail: String }

On the two wrapper roots, whose gated spelling is `String`, that scanned
with ZERO findings. On the bridge the same move with `Detail` is
`error[E0530]: let bindings cannot shadow tuple structs` while the newtype
is in scope, so #500's narrowing already closes it there by type.

Resolving which `String` a use refers to is beyond this text-based guard,
so the BINDING is the finding instead: the drop-don't-resolve move
`types.alias_shadowed_names` makes for type aliases. A pattern that binds a
gated type spelling is never legitimate code, so denying it costs nothing.

#509 matched only the token right after `let`. #883 reads PATTERN SPANS
instead, wherever Rust binds a name:

- a `let` pattern (so `if let` / `while let` too), up to its depth-0 `=`,
  `:` or `;`;
- a `for` pattern, up to its depth-0 `in`;
- each `fn` parameter and closure `|..|` parameter, up to its depth-0 `:`;
- a `match` arm pattern, read forward through the match body, up to the
  arm's guard (`if`) or `=>`; guards and arm bodies are skipped.

Inside a span, a bare gated spelling (optionally `r#`) is a binding unless
it is part of a path (`::` on either side), the head of a constructor,
struct or generic pattern (`(`, `{`, `<` or `!` after it), or a turbofish
argument (`None::<String>`), so `let Detail(inner) = d` stays clean.

LIMITS. Spans are found by bracket counting over the discovery view, not
by a parser, and each limit below is a binding that scans clean:

- A closure is recognised by the token before its opening `|` (`(`, `,`,
  `=`, `:`, `;`, `{`, `[`, `]`, `&`, `|`, `=>`, `move`, `return`,
  `async`), so a closure opened after any other token is not read.
- A `match` arm ends at its body's depth-0 `,`, or after a depth-0 block
  not continued by `.`, `?` or `else`. A body that breaks that rule, such
  as a depth-0 comma outside brackets (`|a, b| ..`, `as Map<K, V>`) or a
  block followed by a binary operator, ends its arm early, and the next
  span starts inside the body. That span still runs on to the next `=>`,
  so the misread usually only widens it. The exception: when the misread
  body text holds a depth-0 `if` and the next arm has no guard, the cut at
  the arm's LAST depth-0 `if` lands in that body text, and the next arm's
  pattern after it is not read.
- A `for` whose item header holds an `impl` (after the last `;`, `{` or `}`)
  is read as `impl Trait for Type` and skipped. A loop `for` that followed
  an `impl` in the same statement would be skipped too; Rust has no such
  statement. An impl header the skip misses (a `;` inside its generics,
  `impl Tr<[u8; 4]> for B`) finds no depth-0 `in` before its enclosing
  block (or the file) ends, so it yields no span (`WN10`).
- Macro-generated bindings are invisible, as for every rule here.

A misread in the other direction is a finding, never a silent pass.
"""

from __future__ import annotations

import re

# The spellings E3's arm 3 accepts as a declaration's type position. Shared
# with that arm so the binding check cannot drift from the acceptance it
# protects.
GATED_TYPE_SPELLINGS = ("String", "Detail")

# The `Finding.variant` this check's findings carry, so the scan's report
# can describe them as a binding rather than as a field initializer.
GATED_TYPE_BINDING_VARIANT = "<binding shadows gated type>"

# A gated spelling inside a pattern span that is a fresh BINDING: not a path
# segment (`::` before or after) and not the head of a tuple-struct, struct,
# generic or macro pattern. `r#String` is the raw spelling of the same name.
_BOUND_NAME_RE = re.compile(
    r"(?<![\w.])(?<!::)(?:r#)?("
    + "|".join(GATED_TYPE_SPELLINGS)
    + r")\b(?!\s*(?:::|\(|\{|<|!))"
)

_LET_RE = re.compile(r"\blet\b")
_FOR_RE = re.compile(r"\bfor\b(?!\s*<)")
_FN_RE = re.compile(r"\bfn\s+(?:r#)?[A-Za-z_]\w*\s*")
_IN_RE = re.compile(r"in\b")
_IF_RE = re.compile(r"if\b")
_ELSE_RE = re.compile(r"else\b")
_MATCH_RE = re.compile(r"\bmatch\b")
_CLOSURE_KEYWORDS = ("move", "return", "async")
_OPENERS = "([{"
_CLOSERS = ")]}"


def _is_path_colon(view: str, i: int) -> bool:
    """Whether the `:` at `i` is half of a `::` path separator."""
    return view[i - 1 : i] == ":" or view[i + 1 : i + 2] == ":"


def _is_arrow(view: str, i: int) -> bool:
    """Whether the `>` at `i` closes `->` rather than a generic list."""
    return view[i - 1 : i] == "-"


def _skip_generics(view: str, i: int) -> int:
    """`i` is at a `<`; the index just past its matching `>`."""
    depth = 0
    while i < len(view):
        c = view[i]
        if c == "<":
            depth += 1
        elif c == ">" and not _is_arrow(view, i):
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return i


def _items(view: str, start: int, end: int) -> list[tuple[int, int]]:
    """The PATTERN part of each comma-separated parameter in
    `view[start:end]`: from the item's start to its depth-0 `:` (or the item's
    end, for `self` and untyped closure parameters). Generics in a type part
    are counted, so `HashMap<String, String>` is not split."""
    spans: list[tuple[int, int]] = []
    depth = 0
    item, pattern_end = start, None
    i = start
    while i < end:
        c = view[i]
        if c in _OPENERS or (c == "<" and pattern_end is not None):
            depth += 1
        elif c in _CLOSERS or (
            c == ">" and pattern_end is not None and not _is_arrow(view, i)
        ):
            depth -= 1
        elif depth == 0 and c == ":" and pattern_end is None and not _is_path_colon(view, i):
            pattern_end = i
        elif depth == 0 and c == ",":
            spans.append((item, pattern_end if pattern_end is not None else i))
            item, pattern_end = i + 1, None
        i += 1
    spans.append((item, pattern_end if pattern_end is not None else end))
    return spans


def _let_spans(view: str) -> list[tuple[int, int]]:
    spans = []
    for m in _LET_RE.finditer(view):
        depth, i = 0, m.end()
        while i < len(view):
            c = view[i]
            if c in _OPENERS:
                depth += 1
            elif c in _CLOSERS:
                depth -= 1
                if depth < 0:
                    break
            elif depth == 0 and (
                c in "=;" or (c == ":" and not _is_path_colon(view, i))
            ):
                break
            i += 1
        spans.append((m.end(), i))
    return spans


def _is_impl_header_for(view: str, at: int) -> bool:
    """Whether the `for` at `at` is `impl Trait for Type`'s: an `impl` in the
    same item header, i.e. after the last `;`, `{` or `}` before it."""
    header_start = max(view.rfind(c, 0, at) for c in ";{}") + 1
    return re.search(r"\bimpl\b", view[header_start:at]) is not None


def _for_spans(view: str) -> list[tuple[int, int]]:
    """`for <pattern> in`. An `impl Trait for Type` header is skipped, and
    `for<'a>` never matches."""
    spans = []
    for m in _FOR_RE.finditer(view):
        if _is_impl_header_for(view, m.start()):
            continue
        depth, i = 0, m.end()
        while i < len(view):
            c = view[i]
            if c in _OPENERS:
                depth += 1
            elif c in _CLOSERS:
                depth -= 1
                if depth < 0:
                    break
            elif depth == 0 and c == ";":
                break
            elif depth == 0 and _IN_RE.match(view, i) and not (view[i - 1].isalnum() or view[i - 1] == "_"):
                spans.append((m.end(), i))
                break
            i += 1
    return spans


def _fn_param_spans(view: str) -> list[tuple[int, int]]:
    spans = []
    for m in _FN_RE.finditer(view):
        i = m.end()
        if view[i : i + 1] == "<":
            i = _skip_generics(view, i)
            while i < len(view) and view[i].isspace():
                i += 1
        if view[i : i + 1] != "(":
            continue
        depth, j = 0, i
        while j < len(view):
            if view[j] in _OPENERS:
                depth += 1
            elif view[j] in _CLOSERS:
                depth -= 1
                if depth == 0:
                    break
            j += 1
        spans += _items(view, i + 1, j)
    return spans


def _opens_closure(view: str, i: int) -> bool:
    """Whether the `|` at `i` opens a closure's parameter list, judged by the
    token before it (an operand before it makes it a bitwise or)."""
    k = i - 1
    while k >= 0 and view[k].isspace():
        k -= 1
    if k < 0:
        return False
    # `&` is `&|x| ..`; `|` is a curried closure, `|a| |b| ..`; `]` ends an
    # attribute on the closure, `#[allow(..)] |x| ..`.
    if view[k] in "(,=:;{[]&|" or view[k - 1 : k + 1] == "=>":
        return True
    word = re.search(r"(\w+)$", view[: k + 1])
    return bool(word) and word.group(1) in _CLOSURE_KEYWORDS


def _closure_param_spans(view: str) -> list[tuple[int, int]]:
    spans = []
    for i, c in enumerate(view):
        if c != "|" or view[i + 1 : i + 2] == "|" or view[i - 1 : i] == "|":
            continue
        if not _opens_closure(view, i):
            continue
        depth, j = 0, i + 1
        while j < len(view):
            d = view[j]
            if d in _OPENERS:
                depth += 1
            elif d in _CLOSERS:
                depth -= 1
                if depth < 0:
                    break
            elif depth == 0 and d == ";":
                break
            elif depth == 0 and d == "|":
                spans += _items(view, i + 1, j)
                break
            j += 1
    return spans


def _step(view: str, i: int, depth: int) -> tuple[int, int]:
    """Advance past the token at `i`, tracking bracket depth. A turbofish
    `::<..>` is one token, so its commas and `>` never end anything."""
    if view.startswith("::<", i):
        return _skip_generics(view, i + 2), depth
    if view[i] in _OPENERS:
        return i + 1, depth + 1
    if view[i] in _CLOSERS:
        return i + 1, depth - 1
    return i + 1, depth


def _starts_word(view: str, i: int, pattern: re.Pattern[str]) -> bool:
    """Whether the keyword `pattern` matches at `i` as a whole word."""
    before = view[i - 1 : i]
    return bool(pattern.match(view, i)) and not (before.isalnum() or before == "_")


def _skip_space_and_commas(view: str, i: int) -> int:
    while i < len(view) and (view[i].isspace() or view[i] == ","):
        i += 1
    return i


def _arm_body_end(view: str, i: int) -> int:
    """The end of the arm body starting at `i`: after its depth-0 `,`, at the
    match's closing `}`, or after a depth-0 block that is not continued by
    `.`, `?` or `else` (a block-like body needs no comma)."""
    depth = 0
    while i < len(view):
        c = view[i]
        if depth == 0 and c == ",":
            return i + 1
        if depth == 0 and c in _CLOSERS:
            return i
        if depth == 1 and c == "}":
            j = i + 1
            while j < len(view) and view[j].isspace():
                j += 1
            if not (view.startswith((".", "?"), j) or _ELSE_RE.match(view, j)):
                return i + 1
        i, depth = _step(view, i, depth)
    return i


def _match_arm_spans(view: str) -> list[tuple[int, int]]:
    """Each `match` arm's pattern, read FORWARD through the match body: from
    the arm's start to its last depth-0 `if` (the guard, an expression) or
    its `=>`. Arm bodies are skipped, not read."""
    spans = []
    for m in _MATCH_RE.finditer(view):
        i, depth = m.end(), 0
        while i < len(view) and not (depth == 0 and view[i] == "{"):
            if depth == 0 and view[i] in ")];":
                break
            i, depth = _step(view, i, depth)
        if view[i : i + 1] != "{":
            continue
        i = _skip_space_and_commas(view, i + 1)
        while i < len(view) and view[i] != "}":
            start, guard, depth = i, None, 0
            while i < len(view) and not (
                depth == 0 and (view.startswith("=>", i) or view[i] in _CLOSERS)
            ):
                if depth == 0 and _starts_word(view, i, _IF_RE):
                    guard = i
                i, depth = _step(view, i, depth)
            if not view.startswith("=>", i):
                break
            spans.append((start, guard if guard is not None else i))
            i = _skip_space_and_commas(view, _arm_body_end(view, i + 2))
    return spans


def _turbofish_ranges(view: str) -> list[tuple[int, int]]:
    """Every `::<..>` group: generic ARGUMENTS, never a binding
    (`None::<String>`, `Wrapper::<String>(x)`)."""
    return [(m.start(), _skip_generics(view, m.start() + 2)) for m in re.finditer(r"::<", view)]


def gated_type_bindings(view: str) -> list[tuple[int, str]]:
    """Every `(offset, name)` where `view` binds a local named after a gated
    type. Run it on the discovery view, so a binding inside a comment or a
    string literal is not a match."""
    found: dict[int, str] = {}
    turbofish = _turbofish_ranges(view)
    for span_finder in (
        _let_spans,
        _for_spans,
        _fn_param_spans,
        _closure_param_spans,
        _match_arm_spans,
    ):
        for start, end in span_finder(view):
            for m in _BOUND_NAME_RE.finditer(view, start, end):
                if not any(s <= m.start() < e for s, e in turbofish):
                    found[m.start()] = m.group(1)
    return sorted(found.items())
