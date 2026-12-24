"""Section RTS check 5 -- LOCAL parity-order assertions for `record`,
`block_file`, `contact_card` and `bundle_file`, split out of `rule_token_seeds.py` (fix
round 1, task 10) once this file's own growth pushed the parent past the
project's 500-line split threshold.

CHECK 5 IS PARITY, NOT SPEC. Two-fault bodies built here (bar
`contact_card`'s, read from `card_order_kat.json` since #702), never
committed as corpus seeds:
vault-format §6.1 and §6.3 fix no report order for `record`/`block_file`, and
crypto-design §6 fixes none for `contact_card` either (#618's lesson; #668).
The `record` rows pin the phase order `py_decode_record` shares with
`record::decode` by design -- walk, map, per-key checks in wire order,
missing keys, canonical form last -- the `block_file` row pins that a table
is judged at its FIRST adjacent pair that is not strictly ascending, as
`block.rs` does, and the `contact_card` rows pin the order
`py_decode_contact_card` shares with `card.rs::from_canonical_cbor`, and the
`bundle_file` rows pin where §3's `format_version` check sits among its
neighbours, as `unlock::bundle_file::decode` places it. So a
drift in Python's order reds here rather than only in a local full-corpus
replay. Every committed seed plants ONE fault, so the CI replay cannot see
an order drift at all; this check is what does.

Rust's side of the parity: `core/src/vault/record_order_tests.rs` for
`record`, one `#[test]` per row, each asserting the exact `RecordError` and
a control per fault (bar the truncated-key regression pin; two of those
controls are bare maps that also lack the required keys, as that module's
doc says); `core/tests/vault.rs`'s
`a_vector_clock_disordered_before_a_later_repeat_reports_the_disorder` for
`block_file`; `core/src/identity/card_order_tests/` for `contact_card`,
the same shape bar its last four rows' single control, and the one twin
whose bodies are SHARED: both sides read `core/tests/data/card_order_kat.json`
(#702);
`core/src/unlock/bundle_file.rs`'s
`*_outranks_*` tests for `bundle_file`.

HOW MANY rows each side holds is ONE declaration,
`core/tests/data/ordering_case_counts.json` (#705): each builder here must
build exactly its count, and each Rust twin site lists its tests in an
`ORDER_TWINS` table that must hold exactly its count, so deleting a row on
EITHER side reds. Before it the count was a constant here alone, and a
deleted Rust twin left the property half-proven with both sides green.

Each row names the drift it catches. A row naming `None` is a regression pin
only: its body was measured to report the same token under the pre-#641
order, because the entry scan meets a truncated key before any key type is
read. The `record`/`block_file` rows need TWO controls to prove
a two-fault body actually discriminates; `contact_card`'s last four rows
(the `created_at` ones) need only ONE, and that is structural rather than an
oversight -- see `_card_ordering_cases`'s own docstring.
"""

from __future__ import annotations

import os
from typing import NamedTuple

from conformance_lib import fixtures
from conformance_lib.codec import record_rules
from conformance_lib.constants import FILE_KIND_IDENTITY_BUNDLE, FORMAT_VERSION, VECTOR_CLOCK_ENTRY_LEN
from conformance_lib.cursor import Cursor, ParseError
from conformance_lib.diff_replay import replay_bytes
from conformance_lib.wire.block_file import parse_header

_FLOAT16_ZERO = bytes([0xF9, 0x00, 0x00])
_ARRAY_1_HEAD = bytes([0x81])
_MAP_1_HEAD = bytes([0xA1])
_MAP_2_HEAD = bytes([0xA2])
_TAG_1_HEAD = bytes([0xC1])
# An unsigned integer 1, in a map-key position where only text is allowed.
_UINT_1 = bytes([0x01])
# RFC 8949 §3.3 simple value 23: well-formed nowhere in this format.
_UNDEFINED = bytes([0xF7])
# A text head declaring 3 bytes, followed by 1.
_TRUNCATED_TEXT = bytes([0x63, 0xFF])
_TRAILING_BYTE = bytes([0x00])
_UUID_LEN = record_rules.RECORD_UUID_LEN
# The committed accepting base the `block_file` case is spliced into.
_BLOCK_BASE = "golden.bin"
# §6.1: the vector-clock entry count is a big-endian u16.
_U16_LEN = 2
# Leading id bytes that compare strictly, whatever the rest of the id holds.
_LOW_LEAD = 0x00
_HIGH_LEAD = 0xFF
# The committed accepting base the `bundle_file` cases are planted into.
_BUNDLE_BASE = "golden.bin"
# §3: magic (u32), then format_version (u16), then file_kind (u16).
_BUNDLE_FORMAT_VERSION_AT = 4
_BUNDLE_FILE_KIND_AT = 6


class _OrderingCase(NamedTuple):
    """One parity-order row. Built by keyword everywhere (#703): `label` and
    `token` are both `str`, so a positional swap type-checks and fails with a
    confusing message."""

    label: str
    body: bytes
    # The token the shared order names.
    token: str
    # The drift the row catches; `None` marks a regression pin only.
    drift: str | None


def _block_file_ordering_cases() -> tuple[_OrderingCase, ...]:
    """One two-fault `block_file` body: a vector clock `[high, low, low]`.

    Its first adjacent pair is out of order and its second is a repeat, each
    of which alone names a different token (the committed
    `array_sort_order__vector_clock` and `repeated_array_value__vector_clock`
    seeds are exactly those single faults).  §6.1 fixes no order between the
    two (#668), so this is parity only: both implementations report the FIRST
    adjacent pair that is not strictly ascending, as `block.rs`'s `match cmp`
    over `windows(2)` does, and a reader that scans the whole table for a
    repeat before judging order names `repeated_array_value` instead
    (measured).
    """
    base = (fixtures.fuzz_seed_dir("block_file") / _BLOCK_BASE).read_bytes()
    header, after = parse_header(Cursor(buf=base, pos=0))
    entries_at = after.pos - len(header.vector_clock) * VECTOR_CLOCK_ENTRY_LEN
    count_at = entries_at - _U16_LEN
    entry = base[entries_at:entries_at + VECTOR_CLOCK_ENTRY_LEN]
    table = [bytes([lead]) + entry[1:] for lead in (_HIGH_LEAD, _LOW_LEAD, _LOW_LEAD)]
    body = base[:count_at] + len(table).to_bytes(_U16_LEN, "big") + b"".join(table) + base[after.pos:]
    return (
        _OrderingCase(
            label="a vector clock out of order at its first pair and repeated at its second",
            body=body, token="array_sort_order",
            drift="every pair checked for a repeat before any for order"),
    )


def _bundle_file_ordering_cases() -> tuple[_OrderingCase, ...]:
    """Three two-fault `bundle_file` bodies, one per neighbour of the
    `format_version` check -- the only check whose token differs from every
    other §3 fault, so the only one whose POSITION a token can see.

    §3 fixes no report order, so this is parity with
    `unlock::bundle_file::decode` (its Rust twin is that module's
    `*_outranks_*` tests).  Each fault's single-fault control is a committed
    seed: `bad_magic`, `format_version`, `wrong_file_kind` and
    `truncated_bundle_ct`, which name different tokens pairwise.
    """
    base = (fixtures.fuzz_seed_dir("bundle_file") / _BUNDLE_BASE).read_bytes()

    def plant(body: bytes, at: int, value: int) -> bytes:
        return body[:at] + value.to_bytes(_U16_LEN, "big") + body[at + _U16_LEN:]

    bad_version = plant(base, _BUNDLE_FORMAT_VERSION_AT, FORMAT_VERSION + 1)
    return (
        _OrderingCase(
            label="a bad magic beside a bad format_version",
            body=bytes([base[0] ^ 0xFF]) + bad_version[1:], token="container_malformed",
            drift="format_version checked before magic"),
        _OrderingCase(
            label="a bad format_version beside a bad file_kind",
            body=plant(bad_version, _BUNDLE_FILE_KIND_AT, FILE_KIND_IDENTITY_BUNDLE + 1),
            token="unsupported_version", drift="file_kind checked before format_version"),
        _OrderingCase(
            label="a bad format_version on a truncated file",
            body=bad_version[:-1], token="unsupported_version",
            drift="format_version validated only after the whole envelope is read"),
    )


def _record_ordering_cases() -> tuple[_OrderingCase, ...]:
    """Nine two-fault `record` bodies in `record::decode`'s phase order."""
    import cbor2

    base = {
        "record_uuid": os.urandom(_UUID_LEN),
        "record_type": "t",
        "fields": {},
        "created_at_ms": 0,
        "last_mod_ms": 0,
    }
    no_last_mod = {k: v for k, v in base.items() if k != "last_mod_ms"}
    device_uuid = os.urandom(_UUID_LEN)
    return (
        _OrderingCase(
            label="a wrong type beside a missing key",
            body=cbor2.dumps({**no_last_mod, "record_uuid": "text"}, canonical=True),
            token="wrong_type", drift="missing required keys checked before each value"),
        _OrderingCase(
            label="a repeated key whose second copy is a float",
            body=_MAP_2_HEAD + cbor2.dumps("record_type") + cbor2.dumps("t")
            + cbor2.dumps("record_type") + _FLOAT16_ZERO,
            token="rule4_tag_or_float", drift="no whole-body rule-4 walk before interpretation"),
        _OrderingCase(
            label="a truncated key behind a non-text key",
            body=_MAP_2_HEAD + cbor2.dumps(1) + cbor2.dumps(0) + _TRUNCATED_TEXT,
            token="malformed_cbor", drift=None),
        _OrderingCase(
            label="a schema fault followed by trailing bytes",
            body=cbor2.dumps(no_last_mod, canonical=True) + _TRAILING_BYTE,
            token="missing_field", drift="trailing bytes judged before the schema"),
        _OrderingCase(
            label="a non-map top-level item holding a malformed item",
            body=_ARRAY_1_HEAD + _UNDEFINED,
            token="malformed_cbor", drift="the top-level map head read before the walk"),
        _OrderingCase(
            label="a non-text key whose value is malformed",
            body=_MAP_1_HEAD + _UINT_1 + _UNDEFINED,
            token="malformed_cbor", drift="key types read before the walk"),
        _OrderingCase(
            label="a tag wrapping an otherwise valid record map",
            body=_TAG_1_HEAD + cbor2.dumps(base, canonical=True),
            token="rule4_tag_or_float", drift="the top-level map head read before the walk"),
        _OrderingCase(
            label="a field missing a key beside a wrong-typed field value",
            body=cbor2.dumps(
                {**base, "fields": {"f": {"last_mod": "text", "device_uuid": device_uuid}}},
                canonical=True),
            token="wrong_type", drift="a field's missing keys checked before its values"),
        _OrderingCase(
            label="a fault inside a field before a later top-level wrong type",
            body=cbor2.dumps({**base, "record_uuid": "text",
                              "fields": {"f": {"last_mod": 0, "device_uuid": device_uuid}}},
                             canonical=True),
            token="missing_field", drift="the fields map decoded after the top-level entries"),
    )


class _CardOrderRow(NamedTuple):
    """A `card_order_kat.json` row as declared here. Three `str` slots, so it
    is built by keyword, as `_OrderingCase` is (#703)."""

    label: str
    # The token the shared order names.
    token: str
    # The drift the row catches.
    drift: str


# Declared here, independently of the fixture's own `rule` column.
_CARD_ORDER_ROWS = (
    _CardOrderRow(
        label="wrong_type_beside_deferred_card_version", token="wrong_type",
        drift="card_version's value comparison runs once, after the whole entry loop"),
    _CardOrderRow(
        label="repeated_key_second_copy_wrong_type", token="wrong_type",
        drift="the second copy's own value is checked before the duplicate is reported"),
    _CardOrderRow(
        label="wrong_type_beside_trailing_bytes", token="wrong_type",
        drift="trailing bytes are judged only by the final canonical-form re-encode"),
    _CardOrderRow(
        label="undefined_created_at", token="malformed_cbor",
        drift="the well-formedness walk's ban on non-false/true/null simple values runs "
        "before any per-field type check"),
    _CardOrderRow(
        label="deep_created_at", token="malformed_cbor",
        drift="the well-formedness walk's depth limit runs before any per-field type check"),
    _CardOrderRow(
        label="float_created_at", token="rule4_tag_or_float",
        drift="the well-formedness walk's rule-4 check runs before any per-field type check"),
    _CardOrderRow(
        label="narrow_bignum_created_at", token="rule4_tag_or_float",
        drift="the well-formedness walk's rule-4 check runs before the final "
        "canonical-form re-encode"),
    # #698 review, I7/I2: the order BOTH decoders implement here was pinned
    # by nothing. Row 1 covers a wrong TYPE beside a deferred `card_version`;
    # this covers a MISSING KEY beside one, which takes the other branch --
    # Rust answers `InvalidVersion` because `parse_card_map` requires and
    # compares `card_version` before `first_missing_key_in_sorted_order` is
    # ever consulted, and Python defers the comparison to the same post-loop
    # position ahead of its own missing-key report. Reverse either and the
    # pair reads `unsupported_version` against `missing_field`, a live
    # divergence on a strictly compared target (measured both sides).
    _CardOrderRow(
        label="bad_card_version_beside_missing_key", token="unsupported_version",
        drift="card_version's value comparison outranks the missing-key report"),
)


def _card_ordering_cases() -> tuple[_OrderingCase, ...]:
    """Eight two-fault card bodies. The first three (task 10) mirror
    `card.rs::from_canonical_cbor`'s own precedence -- the `card_version !=
    1` comparison deferred until after the whole entry loop, a repeated
    key's SECOND copy checked for its own type before the duplicate is
    reported, and trailing bytes judged only by the final canonical-form
    re-encode, after every entry fault. None is a corpus seed: crypto-design §6
    fixes no report order between them (#618's lesson, restated for the
    card).

    The last four (`created_at`) were committed single-fault seeds until
    review found each ALSO carries a competing, order-dependent verdict:
    the card has no forward-compat `unknown` bag, so a simple-value / depth
    / rule-4 fault can only be planted inside a KNOWN field's value, where a
    per-field type check always also applies. `undefined`, an excessively
    deep array and a float each decode (via `cbor2`, without the walk) to a
    well-formed value that is simply not an integer -- exactly what
    `check_card_value` would then reject as `wrong_type`. A narrow bignum
    folds to a plain integer within the width `cbor2` treats as a native
    int, passing every type check and surviving only until the final
    re-encode -- exactly what a non-shortest-form integer already
    demonstrates as `non_canonical_unclassified`. There is therefore only
    ONE standalone control per row (the competing verdict): the walk's OWN
    verdict has no standalone control, because nothing in the §6 schema can
    isolate it from a competing type check the way `record`'s forward-compat
    bag lets record isolate an unknown-bag fault.

    WHERE THAT CONTROL LIVES, since it is NOT in this file (#698 review,
    S2). Each row below asserts only the two-fault body's token; nothing
    here demonstrates the competing verdict alone, so read the rows as one
    half of a two-sided property. The other half is:

    * the Rust twin, `core/src/identity/card_order_tests/`, where every
      `#[test]` asserts its controls AND the two-fault body; and
    * for four of the rows, a committed single-fault seed that IS the
      competing verdict -- `unsupported_version__card_version_two`,
      `wrong_type__created_at_text`,
      `non_canonical_unclassified__trailing_bytes` and
      `non_canonical_unclassified__non_shortest_created_at`.

    Naming them makes the linkage checkable; before this the docstring
    claimed a control the file does not contain.

    THE BODIES ARE NOT BUILT HERE (#702). Until #702 this function and the
    Rust twin each hand-built their own bodies, so the two could drift
    apart with both green: each side asserted its own verdict on its own
    bytes. Both now read `core/tests/data/card_order_kat.json`, written by
    the twin's `CASES` table, whose `every_kat_row_is_the_body_its_builder_builds`
    binds every row to its builder and to Rust's token. What THIS side adds
    is an independent declaration, `_CARD_ORDER_ROWS`: the fixture's labels
    must be exactly its labels, and each row's `rule` its token, so a
    regenerated fixture cannot quietly become the new contract.
    """
    kat = fixtures.load_json_fixture(fixtures.card_order_kat_path(), "card order KAT")
    rows = kat.get("rows")
    if not isinstance(rows, list):
        raise ValueError("card_order_kat.json has no `rows` list")
    by_label: dict[str, dict] = {}
    for row in rows:
        label = row.get("label") if isinstance(row, dict) else None
        if not isinstance(label, str) or label in by_label:
            raise ValueError(f"card_order_kat.json: a row with a missing or repeated label: {label!r}")
        by_label[label] = row
    declared = [declared_row.label for declared_row in _CARD_ORDER_ROWS]
    if sorted(by_label) != sorted(declared):
        raise ValueError(
            f"card_order_kat.json's labels {sorted(by_label)} are not _CARD_ORDER_ROWS' {sorted(declared)}"
        )
    cases = []
    for declared_row in _CARD_ORDER_ROWS:
        label, want = declared_row.label, declared_row.token
        row = by_label[label]
        if row.get("rule") != want:
            raise ValueError(f"card_order_kat.json: {label} says {row.get('rule')!r}, declared {want!r}")
        body_hex = row.get("body_hex")
        if not isinstance(body_hex, str):
            raise ValueError(f"card_order_kat.json: {label} has no string body_hex")
        cases.append(_OrderingCase(
            label=label, body=bytes.fromhex(body_hex), token=want, drift=declared_row.drift))
    return tuple(cases)


_BUILDERS = (
    ("record", _record_ordering_cases),
    ("block_file", _block_file_ordering_cases),
    ("contact_card", _card_ordering_cases),
    ("bundle_file", _bundle_file_ordering_cases),
)
# The targets check 5 covers; check 0 ties them to `_TARGETS`.
ORDERING_TARGETS = frozenset(target for target, _ in _BUILDERS)


def _ordering_case_counts() -> dict[str, int]:
    """How many cases each builder must build, read from
    `ordering_case_counts.json` (#705). That file is also what every Rust
    twin site asserts its `ORDER_TWINS` table against, so it is the one
    declaration tying this side's row count to the other side's test count:
    a case deleted on either side reds."""
    fixture = fixtures.load_json_fixture(fixtures.ordering_case_counts_path(), "ordering case counts")
    counts = fixture.get("counts")
    # `type(n) is int`, not `isinstance`: a JSON `true` must not count as 1.
    if not isinstance(counts, dict) or any(type(n) is not int for n in counts.values()):
        raise ValueError("ordering_case_counts.json has no `counts` object of integers")
    if set(counts) != ORDERING_TARGETS:
        raise ValueError(
            f"ordering_case_counts.json counts {sorted(counts)}, the builders are {sorted(ORDERING_TARGETS)}"
        )
    return counts


def ordering_issues() -> tuple[list[str], str]:
    try:
        counts = _ordering_case_counts()
    except ValueError as exc:
        return [f"order: {exc}"], "0"
    issues: list[str] = []
    tallies = []
    for target, build in _BUILDERS:
        try:
            cases = build()
        # ValueError: a card_order_kat.json row that disagrees with
        # `_CARD_ORDER_ROWS`, or is malformed.
        except (OSError, ParseError, ValueError) as exc:
            issues.append(f"{target} order: cannot build the cases: {type(exc).__name__}: {exc}")
            tallies.append(f"0/{counts[target]} {target}")
            continue
        if len(cases) != counts[target]:
            # An issue, not a raise: a raise here would end this section at
            # `FAIL: ... (raised ...)` and lose every other target's tally
            # (PR #673 review; the run itself goes on since #682).
            issues.append(
                f"ordering_case_counts.json says {counts[target]} {target} cases, the table holds {len(cases)}"
            )
        failed = 0
        for case in cases:
            verdict = replay_bytes(target, case.body).verdict
            if verdict.get("status") != "reject" or verdict.get("rule") != case.token:
                failed += 1
                caught = f" -- the drift this row catches: {case.drift}" if case.drift else ""
                issues.append(
                    f"{target} order: {case.label} must report {case.token!r}, got {verdict.get('status')} "
                    f"{verdict.get('rule')!r} ({verdict.get('error_class')}: {verdict.get('detail')}){caught}"
                )
        tallies.append(f"{len(cases) - failed}/{len(cases)} {target}")
    return issues, " and ".join(tallies)
