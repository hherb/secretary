"""The wrapper-root self-test control corpus (#486):
`WRAPPER_POSITIVE_CONTROLS` / `WRAPPER_NEGATIVE_CONTROLS`, run through
`payload_guard.selftest.scan_wrapper_control` — the wrapper-root rule set
(`bridge_mode=True` plus E2/E3, no E4; rule E5 runs separately, over
`path_label` + `raw` + the root's `detail_module_rel`, since it needs the
WHOLE FILE TEXT rather than a single self-contained fixture string — see
`WP4`/`WN2`/`WN3` below and `payload_guard.scan.run_real_scan`'s
`format_confinement` wiring).

Written for rule E3's shape 5, which #497/#500 RETIRED on every root once
its four DTO pass-through sites moved onto `detail::project(...)`;
`allow_field_access` is False everywhere now and `WP7` pins the denial. E5
is the rule the wrapper roots take and the bridge does not.

Mirrors `payload_guard.controls.bridge`'s self-contained-fixture design.
`BP43` lives in the BRIDGE corpus rather than here because it asserts what
the bridge root does, not what a wrapper root does — it used to be the
bridge half of shape 5's per-root SCOPING story, and with the flag off
everywhere it and `WP7` now simply pin the same expression denying on both
sides. Read the entry point's module docstring first for the WHY.

A fixture asserting a construct MUST DENY (produce a finding) is a
POSITIVE control here, matching `WP1`'s own precedent ("... is not a
pass-through and must deny") — `WRAPPER_NEGATIVE_CONTROLS` fails the
self-test the moment its fixture produces ANY finding
(`payload_guard.selftest.run_self_test`'s `if found: failures.append(...)`),
so a "must deny" claim can only be encoded as a POSITIVE entry regardless of
how the English reads. `WP3` (a review finding) is placed accordingly.

`WP4`/`WN2`/`WN3` (rule E5) were planned as `WP3`/`WN2`/`WN3`; `WP3` was
already taken by the review finding above by the time they landed, so the
positive control is `WP4` instead. That is why the positive and negative
numbering are out of step.
"""

from __future__ import annotations

# A wrapper `detail.rs` stand-in that declares the #500 projection constructor.
# `project`'s only parameter is a `Detail`, which sits in rule E3's
# `SAFE_PARAM_TYPES` — so unlike `passthrough(&str)` (BP49) the constructor
# survives the signature gate and its call sites are sanctioned.
SELF_TEST_WRAPPER_DETAIL_SRC_WITH_PROJECT = '''
pub(crate) fn arg_len(field: &'static str, n: usize) -> String {
    format!("{field}: {n}")
}

pub(crate) fn project(d: Detail) -> String {
    d.into_string()
}
'''

# A wrapper `detail.rs` stand-in carrying a DECOY type called `Detail` (#500
# fix round 1). `SAFE_PARAM_TYPES` matches the spelling, not the resolved
# type, so before the fix this sanctioned `detail::launder(<anything>)`.
SELF_TEST_WRAPPER_DETAIL_SRC_WITH_DECOY = '''
pub(crate) struct Detail(pub String);

pub(crate) fn launder(d: Detail) -> String {
    d.0
}
'''

# The BY-REFERENCE twin of the fixture above (#504). `&Detail` joined
# `SAFE_PARAM_TYPES` for ffi-py's `fingerprint_mismatch`/`uuid_prefixed`,
# and `_ctor_params_are_safe`'s decoy withdrawal originally subtracted only
# `{"Detail"}` from `allowed` — never `"&Detail"` — so a decoy declared
# beside a BY-REFERENCE constructor sanctioned it while the by-value form
# (WP8) correctly denied (verified by execution before the fix landed).
SELF_TEST_WRAPPER_DETAIL_SRC_WITH_REF_DECOY = '''
pub(crate) struct Detail(pub String);

pub(crate) fn launder(d: &Detail) -> String {
    d.0.clone()
}
'''

# A wrapper `detail.rs` stand-in carrying a DECOY TRAIT called `GatedDetail`
# (#504 review R3) — the same class of hole as the two fixtures above, one
# type over. A wrapper crate cannot implement the BRIDGE's `pub(crate)`
# (sealed) `GatedDetail`, but nothing stops it declaring its OWN local trait
# of the same name and implementing it for `String`; before the fix this
# sanctioned `detail::launder(&impl GatedDetail)` on any wrapper root.
# #515 C3: a decoy for a `SAFE_PARAM_TYPES` member that had NO withdrawal
# of its own. `Path` is representative rather than special — `ErrorKind` and
# `VaultError` decoy identically, and the withdrawal is derived from the set
# so all three (and any future member) are covered by one rule.
SELF_TEST_WRAPPER_DETAIL_SRC_WITH_PATH_DECOY = '''
pub(crate) struct Path(pub String);

pub(crate) fn launder(p: &Path) -> String {
    p.0.clone()
}
'''

SELF_TEST_WRAPPER_DETAIL_SRC_WITH_GATED_DETAIL_DECOY = '''
pub(crate) trait GatedDetail {
    fn render(&self) -> String;
}

impl GatedDetail for String {
    fn render(&self) -> String {
        self.clone()
    }
}

pub(crate) fn launder(d: &impl GatedDetail) -> String {
    d.render()
}
'''

WRAPPER_POSITIVE_CONTROLS: list[tuple] = [
    (
        "WP1 a field access whose last segment is NOT the gated field's own "
        "name is not a DTO pass-through and must deny — shape 5's "
        "final-segment test. Run with `allow_field_access` FORCED ON (#508): "
        "the production flag is OFF (#497/#500), so without the override "
        "this denied at the flag and deleting the final-segment test left "
        "the self-test fully green. `WN6` proves the override reaches E3",
        ''' fn f(a: &A) -> E { E::V { uuid_hex: a.some_other_field } } ''',
        {"rule": "E3", "field": "uuid_hex"},
        {"allow_field_access": True},
    ),
    (
        "WP2 a hand-rolled format! into a gated field denies in a wrapper "
        "root exactly as it does in the bridge — a per-root E3 acceptance "
        "widens the accepted set, it never disables the rule",
        ''' fn f(n: usize) -> E { E::V { detail: format!("got {n}") } } ''',
        {"rule": "E3", "field": "detail"},
    ),
    (
        "WP3 review finding (task 9): a depth-2 chain `a.b.uuid_hex` is a "
        "claim about an intermediate value (`a.b`) this rule has no way to "
        "vouch for, and must DENY even though its final segment is the "
        "gated name. An earlier, unbounded-depth version of "
        "`FIELD_ACCESS_RE` accepted this — wider than the shape it was "
        "written to recognise, and untested in the extra width. Like `WP1` "
        "it runs with `allow_field_access` FORCED ON (#508), so it denies at "
        "`FIELD_ACCESS_RE`'s single-hop test rather than at the production "
        "flag; widening the regex to any depth reds it",
        ''' fn f(a: A) -> E { E::V { uuid_hex: a.b.uuid_hex } } ''',
        {"rule": "E3", "field": "uuid_hex"},
        {"allow_field_access": True},
    ),
    (
        "WP4 rule E5: a hand-rolled format! anywhere in a wrapper crate "
        "outside its sanctioned detail.rs is a finding. This is the class E3 "
        "structurally CANNOT see — ffi-py's platform sink is "
        "`VaultNotAuthor::new_err(format!(...))`, a function ARGUMENT, not a "
        "gated-field initializer, so no extension of E3's initializer model "
        "reaches it. 30/30 production format! sites in these crates are "
        "error-bound, which is what makes confinement cost zero legitimate-"
        "use allowlist entries",
        ''' fn f(a: &str, b: &str) -> PyErr { VaultNotAuthor::new_err(format!("{a}/{b}")) } ''',
        {"rule": "E5"},
    ),
    (
        "WP5 #496: rule E5 consumes the cfg spans as a SKIP LIST too, so the "
        "permissive `\\btest\\b` matcher let `#[cfg(not(test))]` — a "
        "PRODUCTION marker — silence a wrapper `format!`. The E3 half of this "
        "class is BP47/BP48; this is the E5 half, and it is a separate "
        "consumer that would not have been covered by those",
        ''' #[cfg(not(test))]
            fn f(a: &str) -> PyErr { VaultNotAuthor::new_err(format!("{a}")) } ''',
        {"rule": "E5"},
    ),
    (
        "WP6 #500: the INLINE unwrap `detail: detail.into_string()` still "
        "DENIES. Adding `Detail` to SAFE_PARAM_TYPES sanctions a CALL to a "
        "wrapper detail.rs constructor that takes one; it must not also make "
        "a trailing transform legal in a gated initializer. This is the "
        "shape all ~27 wrapper projection arms took before they were routed "
        "through `detail::project`, and it matches neither arm 4 (the "
        "expression is not the bare field name) nor arm 5 (shape 5 is a "
        "single-hop field access, nothing appended)",
        ''' fn f(e: FfiVaultError) -> E { E::V { detail: detail.into_string() } } ''',
        {"rule": "E3", "field": "detail"},
    ),
    (
        "WP7 #497/#500: the single-hop DTO pass-through `uuid_hex: "
        "a.uuid_hex` now DENIES on a wrapper root. It was E3 shape 5's whole "
        "purpose and this control was `WN1`, asserting the opposite; #500 "
        "moved all four live sites onto `detail::project(...)`, so the "
        "acceptance had ZERO users, and shape 5 admits an ARBITRARY "
        "single-hop receiver — a local of any type, including one declared "
        "outside every scan root — which is wider than the four DTOs that "
        "justified it. `ScanRoot.allow_field_access`'s own docstring says an "
        "acceptance granted where nothing needs it is a laundering door for "
        "free, so it was switched off. Flipping either wrapper root back to "
        "True must make this control stop firing",
        ''' fn f(a: A) -> E { E::V { uuid_hex: a.uuid_hex } } ''',
        {"rule": "E3", "field": "uuid_hex"},
    ),
    (
        "WP8 #500 fix round 1: a LOCALLY-DECLARED decoy type named `Detail` "
        "in a wrapper's own detail.rs must NOT satisfy SAFE_PARAM_TYPES' "
        "spelling test. The set matches the TEXT `Detail`, not the resolved "
        "type, and only the BRIDGE declares the authentic newtype — so "
        "`pub(crate) struct Detail(pub String)` plus `launder(d: Detail)` "
        "made `detail::launder(Detail(anything))` scan OK (verified by "
        "execution). The constructor must now be DROPPED from the "
        "sanctioned set, so its call site denies. Setting "
        "`owns_detail_type=True` on a wrapper root must make this stop firing",
        ''' fn f(x: String) -> E { E::V { detail: detail::launder(Detail(x)) } } ''',
        {"rule": "E3", "field": "detail"},
        {"detail_src": SELF_TEST_WRAPPER_DETAIL_SRC_WITH_DECOY},
    ),
    (
        # NOTE: labelled `WP10`, not `WP9` — `WP9` was already taken by
        # `check_wrapper_alias_collision_isolated_from_decoy_check` in
        # `selftest.py` (#500 fix round 2, "Important 1"), a DIFFERENT
        # control (wrapper cross-file alias collision) that predates this
        # one. Caught during this control's own review before it shipped
        # with a colliding label.
        "WP10 #504: the BY-REFERENCE twin of WP8. Adding `&Detail` to "
        "SAFE_PARAM_TYPES (for ffi-py's fingerprint_mismatch/uuid_prefixed) "
        "must not admit a wrapper decoy `&Detail` any more than the by-value "
        "form does. `_ctor_params_are_safe`'s decoy withdrawal originally "
        "subtracted only `{\"Detail\"}` from `allowed`, leaving `&Detail` "
        "sanctioned for a locally-declared decoy beside a by-reference "
        "constructor (verified by execution before the fix; the withdrawal "
        "is now DERIVED via `\\bDetail\\b`, see `_ctor_params_are_safe`'s "
        "own docstring). Setting `owns_detail_type=True` on a wrapper root "
        "must make this stop firing, same as WP8",
        ''' fn f(x: String) -> E { E::V { detail: detail::launder(&Detail(x)) } } ''',
        {"rule": "E3", "field": "detail"},
        {"detail_src": SELF_TEST_WRAPPER_DETAIL_SRC_WITH_REF_DECOY},
    ),
    (
        "WP11 #504 review R3: a LOCALLY-DECLARED decoy TRAIT named "
        "`GatedDetail` reproduces the WP8/WP10 bypass one type over. A "
        "wrapper crate cannot implement the BRIDGE's `pub(crate)` (sealed) "
        "`GatedDetail`, but nothing stops it declaring its OWN local trait "
        "of that name, implementing it for `String`, and writing "
        "`fn launder(d: &impl GatedDetail) -> String` — before the fix this "
        "sanctioned `detail::launder(&some_runtime_string)` on any wrapper "
        "root (verified by execution). Census: zero live wrapper "
        "constructors take `&impl GatedDetail` today, so closing this cost "
        "no call-site fallout. Setting `owns_detail_type=True` on a "
        "wrapper root must make this stop firing, same as WP8/WP10 — see "
        "`sanctioned_constructor_names`'s docstring for why the SAME flag "
        "gates both the `Detail` and `GatedDetail` decoys",
        ''' fn f(x: String) -> E { E::V { detail: detail::launder(&x) } } ''',
        {"rule": "E3", "field": "detail"},
        {"detail_src": SELF_TEST_WRAPPER_DETAIL_SRC_WITH_GATED_DETAIL_DECOY},
    ),
    (
        "WP12 #515 C3: the GENERAL form of WP8/WP10/WP11. Every "
        "`SAFE_PARAM_TYPES` member is matched by SPELLING and none is "
        "resolved, so `&Path` — like `ErrorKind` and "
        "`&secretary_core::vault::VaultError` — was decoy-able by a local "
        "`struct Path(pub String)` in a wrapper's own detail.rs, with NO "
        "withdrawal behind it. Verified by execution against the REAL scan "
        "before the fix: `detail::launder(&detail::Path(x))` for an "
        "arbitrary runtime `x` produced ZERO findings. CLAUDE.md described "
        "the residual as 'two members', which was the overclaim — the "
        "withdrawal set is now DERIVED from `SAFE_PARAM_TYPES` "
        "(`SHADOWABLE_PARAM_IDENTS`), so a future member brings its own "
        "identifiers and cannot be forgotten here",
        ''' fn f(x: String) -> E { E::V { detail: detail::launder(&detail::Path(x)) } } ''',
        {"rule": "E3", "field": "detail"},
        {"detail_src": SELF_TEST_WRAPPER_DETAIL_SRC_WITH_PATH_DECOY},
    ),
    (
        "WP13 #499: `format_args!` is `format!` under its expansion's name. "
        "`std::fmt::format(format_args!(..))` is literally what `format!` "
        "expands to, compiles, and scanned with ZERO findings while the "
        "matcher knew only the spelling `format!`",
        ''' fn f(e: &E) -> PyErr { PyErr::new_err(std::fmt::format(format_args!("{e}"))) } ''',
        {"rule": "E5", "field": "format_args!"},
    ),
    (
        "WP14 #499: a macro RENAME. After `use std::format as fmt2;` the call "
        "site `fmt2!(..)` carries no spelling a text matcher can know, so "
        "the IMPORT is the finding. The call below must not be what fires: "
        "the expectation pins the rename's own field",
        ''' use std::format as fmt2;
            fn f(e: &E) -> PyErr { PyErr::new_err(fmt2!("{e}")) } ''',
        {"rule": "E5", "field": "format as"},
    ),
    (
        "WP15 #499: the rename is a finding INSIDE the sanctioned detail "
        "module too. `format!` is legal there (WN2), but `pub(crate) use "
        "std::format_args as fa;` in detail.rs re-exports the macro, and "
        "`std::fmt::format(crate::detail::fa!(..))` then composes a string "
        "anywhere in the crate with no call site this rule can see. Moving "
        "the rename check behind the detail-module exemption must make this "
        "stop firing. The fixture renames `format_args` and WP14 renames "
        "`format`, so each name the matcher knows has its own control",
        ''' pub(crate) use std::format_args as fa; ''',
        {"rule": "E5", "field": "format as"},
        {"path_label": "ffi/secretary-ffi-py/src/detail.rs"},
    ),
    (
        "WP16 #499 review: WP15 without the word `as`. A `macro_rules!` in "
        "the sanctioned detail module whose body spells `format_args!` is "
        "exempt there like any `format!`, and `pub(crate) use fa;` hands it "
        "to the whole crate, so `crate::detail::fa!(..)` composes a string "
        "with no spelling the call-site matcher knows. Census at #499: zero "
        "`macro_rules!` in either wrapper crate, so the detail module may "
        "not define one at all",
        ''' macro_rules! fa { ($($t:tt)*) => { format_args!($($t)*) } }
            pub(crate) use fa; ''',
        {"rule": "E5", "field": "macro_rules!"},
        {"path_label": "ffi/secretary-ffi-py/src/detail.rs"},
    ),
    (
        "WP17 #509: a LOCAL BINDING named after the gated type. E3's arm 3 "
        "accepts the bare token `String` as a declaration's type position, "
        "and on a wrapper root `String` is the gated spelling, so "
        "`let String = <runtime>; E::V { detail: String }` read as a "
        "declaration and scanned with ZERO findings against ffi-uniffi "
        "(verified by execution). `non_snake_case` is a warning, not an "
        "error, so it compiles. The `let` is now the finding — the "
        "drop-don't-resolve move `alias_shadowed_names` makes — and the "
        "expectation pins its field, so the initializer is not what fires",
        ''' fn f() -> E {
                #[allow(non_snake_case)]
                let String = leak_a_runtime_string();
                E::V { detail: String }
            } ''',
        {"rule": "E3", "field": "String"},
    ),
    (
        "WP18 #509 review: the RAW-IDENTIFIER spelling of WP17. `r#String` "
        "is the same identifier as `String`, so the use site is still the "
        "bare token arm 3 accepts; the first version of the binding regex "
        "required the bare name after `let` and scanned this with zero "
        "findings",
        ''' fn f() -> E {
                #[allow(non_snake_case)]
                let r#String = leak_a_runtime_string();
                E::V { detail: String }
            } ''',
        {"rule": "E3", "field": "String"},
    ),
    # WP19-WP26 (#883): WP17's shadow introduced other than by a plain `let`.
    # Each scanned with ZERO findings before the binding check read pattern
    # spans rather than the one token after `let`.
    (
        "WP19 #883: a FUNCTION PARAMETER named after the gated type",
        ''' #[allow(non_snake_case)]
            fn f(String: String) -> E { E::V { detail: String } } ''',
        {"rule": "E3", "field": "String"},
    ),
    (
        "WP20 #883: the parameter after a comma, with `mut` and the raw "
        "spelling `r#String`",
        ''' #[allow(non_snake_case)]
            fn f(a: u8, mut r#String: String) -> E { E::V { detail: String } } ''',
        {"rule": "E3", "field": "String"},
    ),
    (
        "WP21 #883: a CLOSURE parameter named after the gated type",
        ''' fn f() -> impl Fn(String) -> E {
                #[allow(non_snake_case)]
                move |String| E::V { detail: String }
            } ''',
        {"rule": "E3", "field": "String"},
    ),
    (
        "WP22 #883: a `match` ARM binding named after the gated type",
        ''' fn f(x: String) -> E {
                #[allow(non_snake_case)]
                match x { String => E::V { detail: String } }
            } ''',
        {"rule": "E3", "field": "String"},
    ),
    (
        "WP23 #883: a `for` binding named after the gated type",
        ''' fn f(v: Vec<String>) {
                #[allow(non_snake_case)]
                for String in v { sink(E::V { detail: String }); }
            } ''',
        {"rule": "E3", "field": "String"},
    ),
    (
        "WP24 #883: the name in PARENTHESES after `let`",
        ''' fn f() -> E {
                #[allow(non_snake_case)]
                let (String) = leak_a_runtime_string();
                E::V { detail: String }
            } ''',
        {"rule": "E3", "field": "String"},
    ),
    (
        "WP25 #883: the name as a TUPLE element of a `let` pattern",
        ''' fn f() -> E {
                #[allow(non_snake_case)]
                let (a, String) = (1u8, leak_a_runtime_string());
                E::V { detail: String }
            } ''',
        {"rule": "E3", "field": "String"},
    ),
    (
        "WP26 #883: the name inside an `if let` constructor pattern",
        ''' fn f(o: Option<String>) -> E {
                #[allow(non_snake_case)]
                if let Some(String) = o { return E::V { detail: String }; }
                E::V { detail: "none" }
            } ''',
        {"rule": "E3", "field": "String"},
    ),
]

WRAPPER_NEGATIVE_CONTROLS: list[tuple] = [
    (
        "WN2 rule E5: format! INSIDE the sanctioned detail module is the "
        "whole point of having one",
        ''' pub(crate) fn arg_len(field: &'static str, n: usize) -> String { format!("{field}: {n}") } ''',
        {"path_label": "ffi/secretary-ffi-py/src/detail.rs"},
    ),
    (
        "WN3 rule E5: a #[cfg(test)] format! never reaches a platform — the "
        "10 `let rendered = format!(\"{err}\")` assertion sites in the uniffi "
        "errors/ modules are exactly this shape",
        '''
        #[cfg(test)]
        mod tests {
            #[test]
            fn renders() { let rendered = format!("{err}"); assert!(!rendered.is_empty()); }
        }
        ''',
    ),
    (
        "WN4 #500: `uuid_hex: detail::project(a.uuid_hex)` — the shape every "
        "wrapper projection arm takes once the bridge's gated fields are "
        "`Detail`. Accepted as E3 shape 2 (a sanctioned call consuming the "
        "WHOLE initializer), which requires `project` to survive the #496 "
        "signature gate; that in turn requires `Detail` in SAFE_PARAM_TYPES. "
        "Removing `Detail` from that set must make this control FIRE — and "
        "reds the real scan at 27 sites",
        ''' fn f(a: A) -> E { E::V { uuid_hex: detail::project(a.uuid_hex) } } ''',
        {"detail_src": SELF_TEST_WRAPPER_DETAIL_SRC_WITH_PROJECT},
    ),
    (
        "WN5 #499: the rename matcher keys on the whole identifier. An "
        "`as` cast or rename of a name that merely CONTAINS `format` "
        "(`Formatter`, `preformat`, `format_width`) is not a rename of the "
        "macro",
        ''' use std::fmt::Formatter as Fmt;
            fn f(preformat: u8, format_width: u8) -> usize { preformat as usize + format_width as usize } ''',
    ),
    (
        "WN6 #508: the liveness half of WP1/WP3. With `allow_field_access` "
        "FORCED ON, shape 5 must ACCEPT the single-hop pass-through "
        "`uuid_hex: a.uuid_hex` — WP7's fixture, which denies under the "
        "production flag. Without this, an override that stopped reaching "
        "E3 would leave WP1/WP3 denying at the flag again and green, the "
        "exact vacuity #508 removed",
        ''' fn f(a: A) -> E { E::V { uuid_hex: a.uuid_hex } } ''',
        {"allow_field_access": True},
    ),
    (
        "WN7 #509: the binding matcher keys on the BOUND NAME. A `String` "
        "in a type annotation, a `String::` path, and a `Detail(..)` "
        "tuple-struct DESTRUCTURE are type positions, not a local named "
        "after the gated type, and must stay clean",
        ''' fn f(d: Detail) -> usize {
                let s: String = String::new();
                let mut t = String::with_capacity(4);
                let Detail(inner) = d;
                s.len() + t.len() + inner.len()
            } ''',
    ),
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
]
