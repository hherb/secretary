"""The wrapper-root controls for #883: a local named after the gated type,
bound other than by a plain `let` (WP17/WP18/WN7 in `controls.wrapper` cover
that form, #509).

Spliced into `WRAPPER_POSITIVE_CONTROLS` / `WRAPPER_NEGATIVE_CONTROLS` by
`controls.wrapper`, so they run through `scan_wrapper_control` like every
other wrapper control and share its label-uniqueness check. Kept apart only
so `controls/wrapper.py` stays under the 500-line split threshold.

Each positive scanned with ZERO findings before `rules/e3_type_binding.py`
read pattern spans rather than the one token after `let`. Disabling any one
span finder reds exactly the controls naming its form.
"""

from __future__ import annotations

_BINDING = {"rule": "E3", "field": "String"}

BINDING_POSITIVE_CONTROLS: list[tuple] = [
    (
        "WP19 #883: a FUNCTION PARAMETER named after the gated type",
        ''' #[allow(non_snake_case)]
            fn f(String: String) -> E { E::V { detail: String } } ''',
        _BINDING,
    ),
    (
        "WP20 #883: the parameter after a comma, with `mut` and the raw "
        "spelling `r#String`",
        ''' #[allow(non_snake_case)]
            fn f(a: u8, mut r#String: String) -> E { E::V { detail: String } } ''',
        _BINDING,
    ),
    (
        "WP21 #883: a CLOSURE parameter named after the gated type",
        ''' fn f() -> impl Fn(String) -> E {
                #[allow(non_snake_case)]
                move |String| E::V { detail: String }
            } ''',
        _BINDING,
    ),
    (
        "WP22 #883: a `match` ARM binding named after the gated type",
        ''' fn f(x: String) -> E {
                #[allow(non_snake_case)]
                match x { String => E::V { detail: String } }
            } ''',
        _BINDING,
    ),
    (
        "WP23 #883: a `for` binding named after the gated type",
        ''' fn f(v: Vec<String>) {
                #[allow(non_snake_case)]
                for String in v { sink(E::V { detail: String }); }
            } ''',
        _BINDING,
    ),
    (
        "WP24 #883: the name in PARENTHESES after `let`",
        ''' fn f() -> E {
                #[allow(non_snake_case)]
                let (String) = leak_a_runtime_string();
                E::V { detail: String }
            } ''',
        _BINDING,
    ),
    (
        "WP25 #883: the name as a TUPLE element of a `let` pattern",
        ''' fn f() -> E {
                #[allow(non_snake_case)]
                let (a, String) = (1u8, leak_a_runtime_string());
                E::V { detail: String }
            } ''',
        _BINDING,
    ),
    (
        "WP26 #883: the name inside an `if let` constructor pattern",
        ''' fn f(o: Option<String>) -> E {
                #[allow(non_snake_case)]
                if let Some(String) = o { return E::V { detail: String }; }
                E::V { detail: "none" }
            } ''',
        _BINDING,
    ),
    (
        "WP27 #883 review: a `match` arm whose STRUCT PATTERN has a "
        "lower-case name, which a backward scan from `=>` took for the end "
        "of a previous arm's block body and scanned clean",
        ''' #[allow(non_camel_case_types, non_snake_case)]
            fn f(x: s) -> E { match x { s { a: String } => E::V { detail: String } } } ''',
        _BINDING,
    ),
    (
        "WP28 #883 review: a TURBOFISH struct pattern followed by a guard",
        ''' #[allow(non_snake_case)]
            fn f(x: S<u8>) -> E {
                match x { S::<u8> { a: String } if true => E::V { detail: String } }
            } ''',
        _BINDING,
    ),
    (
        "WP29 #883 review: an arm whose GUARD ends in a block",
        ''' #[allow(non_snake_case)]
            fn f(x: String) -> E { match x { String if unsafe { g() } => E::V { detail: String } } } ''',
        _BINDING,
    ),
    (
        "WP30 #883 review: a closure opened after `&`",
        ''' fn f() -> E {
                #[allow(non_snake_case)]
                h(&|String| E::V { detail: String })
            } ''',
        _BINDING,
    ),
    (
        "WP31 #883 review: a CURRIED closure, whose second parameter list "
        "opens right after the first one closes",
        ''' fn f() -> impl Fn(u8) -> Box<dyn Fn(String) -> E> {
                #[allow(non_snake_case)]
                |a| |String| E::V { detail: String }
            } ''',
        _BINDING,
    ),
    (
        "WP32 #883 PR review: a guard holding a two-argument TURBOFISH. The "
        "backward scan stopped at its comma and never read the pattern",
        ''' #[allow(non_snake_case)]
            fn f(x: Option<String>) -> E {
                match x { Some(String) if g::<u8, u16>() => E::V { detail: String }, _ => h() }
            } ''',
        _BINDING,
    ),
    (
        "WP33 #883 PR review: a guard with a BLOCK in its middle, which the "
        "backward scan took for the end of a previous arm",
        ''' #[allow(non_snake_case)]
            fn f(x: Option<String>) -> E {
                match x { Some(String) if { c() } && d => E::V { detail: String }, _ => h() }
            } ''',
        _BINDING,
    ),
    (
        "WP34 #883 PR review: an arm after a block-like body with NO comma, "
        "so the walk must end the previous arm at its block",
        ''' #[allow(non_snake_case)]
            fn f(x: Option<String>) -> E {
                match x { None => if VERBOSE { h() } else { k() } Some(String) => E::V { detail: String } }
            } ''',
        _BINDING,
    ),
    (
        "WP35 #883 PR review: a TURBOFISH comma in the previous arm's body. "
        "Read as the body's end, it starts the next span inside the body, "
        "where the body's own `if` is taken for the next arm's guard",
        ''' #[allow(non_snake_case)]
            fn f(x: Option<String>) -> E {
                match x { None => g::<A, B>() + if c { 1 } else { 2 }, Some(String) => E::V { detail: String } }
            } ''',
        _BINDING,
    ),
]

BINDING_NEGATIVE_CONTROLS: list[tuple] = [
    (
        "WN8 #883: WN7 for the pattern spans. `String` as a parameter's or "
        "closure parameter's TYPE, inside generics, tuple types, `Fn` "
        "bounds, tuple-struct fields, `impl .. for String`, a path in a "
        "pattern or an arm body, and next to a bitwise `|`, is a type or a "
        "path, never a binding",
        ''' struct T(String);
            enum K { V(String, u8) }
            impl From<u8> for String { fn from(n: u8) -> Self { n.to_string() } }
            fn g<F: Fn(String) -> String>(f: F, m: HashMap<String, String>, t: (String, u8)) -> (u8, String) {
                let c = |s: String, n: u8| s.len() as u8 | n;
                let d = || String::new();
                let v: Vec<String> = Vec::new();
                for (i, s) in v.iter().enumerate() { drop((i, s)); }
                let (a, b): (String, u8) = t;
                if let Some(x) = Some(String::new()) { drop(x); }
                match m.get(&a) { Some(s) => (b, s.clone()), None if b | 1 > 0 => (0, String::new()), _ => (1, String::from("x")) }
            } ''',
    ),
    (
        "WN9 #883 review: an `impl .. for` header followed by a `for` LOOP "
        "with no `;` between them. The first version read the impl header's "
        "`for` as a loop, ran its span on to the loop's `in`, and reported "
        "the parameter TYPE `String` inside the impl body",
        ''' mod m {
                impl A for B { fn f(s: String) -> u8 { 1 } }
            }
            fn g(v: Vec<u8>) {
                impl C for D { fn h(t: String) -> u8 { 2 } }
                for x in v { drop(x); }
            } ''',
    ),
    (
        "WN10 #883 review: an `impl .. for` header the impl skip MISSES, "
        "because a `;` inside its generics (`[u8; 4]`) hides the `impl`. "
        "The `for` span must still end where the enclosing block does "
        "rather than run on to a later loop's `in`",
        ''' mod m {
                impl Tr<[u8; 4]> for B { fn f(s: String) -> u8 { 1 } }
            }
            fn g(v: Vec<u8>) { for x in v { drop(x); } } ''',
    ),
    (
        "WN11 #883 PR review: TURBOFISH arguments in a pattern, a type "
        "annotation inside an arm body that has no trailing comma, and a "
        "type inside a GUARD are never bindings. The backward scan read "
        "the first two; the guard is cut off the arm's span",
        ''' fn f(x: Option<String>, y: W<String>, v: Vec<String>) -> u8 {
                let Wrapper::<String>(w) = y;
                match x {
                    None::<String> => if VERBOSE { let s: String = w; 1 } else { 2 }
                    Some(_) if v.iter().any(|s: &String| s.is_empty()) => 3,
                    Some(_) => 4,
                }
            } ''',
    ),
]
