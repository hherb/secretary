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
- a `match` arm pattern, from the arm's start back from its `=>`.

Inside a span, a bare gated spelling (optionally `r#`) is a binding unless
it is part of a path (`::` on either side) or the head of a constructor,
struct or generic pattern (`(`, `{`, `<` or `!` after it), so
`let Detail(inner) = d` stays clean.

LIMITS. Spans are found by bracket counting over the discovery view, not
by a parser, and each limit below is a binding that scans clean:

- A closure is recognised by the token before its opening `|` (`(`, `,`,
  `=`, `:`, `;`, `{`, `[`, `]`, `&`, `|`, `=>`, `move`, `return`,
  `async`), so a closure opened after any other token is not read.
- A `match` arm's start is the depth-0 `,`, `;` or opening `{` before it,
  or a `}` closing a block that is not a struct pattern. A `}` right before
  the `=>` always belongs to the arm; any other `}` counts as a struct
  pattern only after an upper-case name or a turbofish (`S::<u8> {`). So a
  LOWER-CASE struct pattern (legal under `non_camel_case_types`) that is not
  the arm's last token ends the span early, and the names in it and before
  it are not read: `s { a: String } | t { .. } =>`, or
  `s { a: String } if c =>`.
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


def _matching_open_brace(view: str, close: int) -> int:
    """The index of the `{` matching the `}` at `close`, or -1."""
    depth = 0
    for k in range(close, -1, -1):
        if view[k] == "}":
            depth += 1
        elif view[k] == "{":
            depth -= 1
            if depth == 0:
                return k
    return -1


def _opens_struct_pattern(view: str, brace: int) -> bool:
    """Whether the `{` at `brace` opens a struct pattern (`Type { .. }`)
    rather than a block (`=> {`, `else {`, `if cond {`, `match x {`): an
    upper-case type name or a turbofish (`S::<u8> {`) before it."""
    head = view[:brace]
    word = re.search(r"(\w+)\s*$", head)
    if word and word.group(1)[0].isupper():
        return True
    return re.search(r"::<[^{}=]*>\s*$", head) is not None


def _match_arm_spans(view: str) -> list[tuple[int, int]]:
    spans = []
    for m in re.finditer(r"=>", view):
        depth, k = 0, m.start() - 1
        while k >= 0 and view[k].isspace():
            k -= 1
        # A `}` right before `=>` closes THIS arm's struct pattern or guard
        # block: an arm pattern is never empty, so it cannot end a prior arm.
        last_token = k
        while k >= 0:
            c = view[k]
            if c == "}":
                brace = _matching_open_brace(view, k)
                if brace < 0 or (
                    depth == 0 and k != last_token and not _opens_struct_pattern(view, brace)
                ):
                    break
                k = brace - 1
                continue
            if c in ")]":
                depth += 1
            elif c in "([":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and c in ",;{":
                break
            k -= 1
        spans.append((k + 1, m.start()))
    return spans


def gated_type_bindings(view: str) -> list[tuple[int, str]]:
    """Every `(offset, name)` where `view` binds a local named after a gated
    type. Run it on the discovery view, so a binding inside a comment or a
    string literal is not a match."""
    found: dict[int, str] = {}
    for span_finder in (
        _let_spans,
        _for_spans,
        _fn_param_spans,
        _closure_param_spans,
        _match_arm_spans,
    ):
        for start, end in span_finder(view):
            for m in _BOUND_NAME_RE.finditer(view, start, end):
                found[m.start()] = m.group(1)
    return sorted(found.items())
