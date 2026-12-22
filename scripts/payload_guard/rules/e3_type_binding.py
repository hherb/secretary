"""Rule E3's binding check (#509): a local named after a gated TYPE.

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
`types.alias_shadowed_names` makes for type aliases. A `let` (and therefore
`if let` / `while let`, which contain one) whose bound name is a gated type
spelling is never legitimate code, so denying it costs nothing.

LIMITS: only the `let <name>` form is matched (with `ref` / `mut` and the
raw-identifier spelling `r#String`). The same shadow through a function or
closure PARAMETER (`fn f(String: T)`, `|String| ..`), a `match` arm, a
`for` binding, or a name inside any pattern, parentheses included
(`let (String) = ..`, `let (a, String) = ..`, `if let Some(String) = ..`),
is not — those are the
pattern-bind and parameter gaps E3's arm 4 already records (shapes (a) and
(c) in `check-error-payload-hygiene.py`'s LIMITS), restated for a type
name instead of a field name.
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

# `let [ref] [mut] [r#]<gated type>` not followed by `::`, `(`, `{` or `<`:
# those make it a PATH (`let Detail(inner) = d` destructures the tuple
# struct), not a fresh binding. A type annotation (`let s: String`) never
# matches, because the name right after `let` is `s`. `r#String` is the
# raw-identifier spelling of the same name, and the use site needs no `r#`.
GATED_TYPE_BINDING_RE = re.compile(
    r"\blet\s+(?:ref\s+)?(?:mut\s+)?(?:r#)?("
    + "|".join(GATED_TYPE_SPELLINGS)
    + r")\b(?!\s*(?:::|\(|\{|<))"
)


def gated_type_bindings(view: str) -> list[tuple[int, str]]:
    """Every `(offset, name)` where `view` binds a local named after a gated
    type. Run it on the discovery view, so a `let String` inside a comment
    or a string literal is not a match."""
    return [(m.start(), m.group(1)) for m in GATED_TYPE_BINDING_RE.finditer(view)]
