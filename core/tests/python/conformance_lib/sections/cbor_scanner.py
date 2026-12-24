"""Section CS -- span-recording CBOR scanner unit coverage (§4.2, #592).

Unit coverage for `conformance_lib.codec.scanner`, whose correctness every
forward-compat `unknown` subtree path depends on.
"""

from __future__ import annotations

import pickle
import re

from conformance_lib.codec.cbor_faults import MalformedCbor
from conformance_lib.codec.scanner import (
    DuplicateMapKey,
    NonCanonicalItem,
    Rule62,
    _check_canonical_item,
    _scan_item,
    _scan_map_entries,
    reject_floats_and_tags,
)
from conformance_lib.codec.well_formed import walk_body

#: Absolute floors for Section CS's `walk_body` checks — deliberately NOT
#: `len()` of the case tables they guard, which would be emptied with them.
MIN_PARKING_CASES = 3
MIN_RULE4_CONTROL_CASES = 2


def section_cbor_scanner_units() -> tuple[bool, list[str]]:
    """Unit coverage for the span-recording CBOR scanner (§4.2 support).

    The scanner exists because `cbor2.loads` collapses duplicate map keys
    into a `dict` and therefore cannot reproduce them, while
    `docs/vault-format.md` §4.2 part (1) requires a reader to reproduce an
    unknown subtree's entry order AND its repeated entries. See #592.
    """
    import cbor2

    issues: list[str] = []

    # --- _scan_item consumes exactly one item, for every shape cbor2 emits
    for label, value in [
        ("uint", 1),
        ("large uint", 10**12),
        ("negative", -5000),
        ("bstr", b"\xaa" * 300),
        ("tstr", "hello" * 100),
        ("array", [1, [2, 3], "x"]),
        ("map", {"a": 1, "b": [1, 2]}),
        ("nested map", {"a": {"b": {"c": [1, 2, 3]}}}),
        ("simple values", [True, False, None]),
    ]:
        enc = cbor2.dumps(value)
        end = _scan_item(enc, 0)
        if end != len(enc):
            issues.append(f"_scan_item {label}: consumed {end} of {len(enc)} bytes")

    # --- indefinite-length forms SCAN (structure); canonicality is a
    # --- separate rule checked by _check_canonical_item below.
    for label, raw in [
        ("indefinite map", bytes([0xBF, 0x61, 0x61, 0x01, 0xFF])),
        ("indefinite array", bytes([0x9F, 0x01, 0x02, 0xFF])),
        ("indefinite tstr", bytes([0x7F, 0x61, 0x78, 0xFF])),
        ("indefinite bstr", bytes([0x5F, 0x41, 0xAA, 0xFF])),
    ]:
        end = _scan_item(raw, 0)
        if end != len(raw):
            issues.append(f"_scan_item {label}: consumed {end} of {len(raw)} bytes")

    # --- RFC 8949 §3.2: ai=31 (indefinite) is only valid for majors 2/3/4/5
    # --- (plus major 7, the break code). Major 0 with ai=31 is not a legal
    # --- head at all and must be REJECTED, not scanned as a bare 1-byte item.
    try:
        _scan_item(bytes([0x1F]), 0)
        issues.append("_scan_item major-0 ai=31 must be REJECTED, was accepted")
    except ValueError:
        pass

    # `NonCanonicalItem`'s base class is a cross-cutting contract, and
    # nothing tested it: `conformance_lib.rejection`'s allowlist and
    # `diff_replay.py`'s reject-vs-error split both key on `ValueError`.
    # Dropping the base aborted the whole run at this section with a raw
    # traceback and no `FAIL:` line, taking every later section with it
    # (#614 review); since #682 it is a bare `raised ...` FAIL per section.
    # Swept over every rejection type reachable from this module's decoders,
    # not just the one that had the test: the argument for asserting one
    # type's base applies verbatim to its siblings, and the reviewer who
    # checks only the direction the author tested finds nothing (#589's
    # generalisation). `MalformedCbor` is declared in `codec/cbor_faults.py`,
    # not here -- but every well-formedness raise in `scanner.py` and
    # `well_formed.py` IS one (#641), and `cbor_faults.py`'s own module
    # docstring already claimed this section asserted its base before this
    # loop actually did (#641 review).
    for cls in (NonCanonicalItem, DuplicateMapKey, MalformedCbor):
        if not issubclass(cls, ValueError):
            issues.append(
                f"{cls.__name__} must subclass ValueError -- conformance_lib.rejection's "
                "allowlist and diff_replay's reject/error split both key on it, so losing "
                "the base reclassifies every scanner rejection as a harness failure"
            )

    # `.rule` is a CLOSED domain: vault-format §4.2's six-row table (#615).
    # A bare int -- `NonCanonicalItem(23, ..)` -- must not construct, and
    # must fail as a TypeError: a ValueError would be scored as a verdict by
    # `conformance_lib.rejection`'s allowlist, hiding the programming error.
    for bad in (23, 2):
        try:
            NonCanonicalItem(bad, "probe")
            issues.append(f"NonCanonicalItem({bad!r}, ..) constructed; .rule must be a Rule62 member")
        except TypeError:
            pass
        except Exception as e:
            issues.append(f"NonCanonicalItem({bad!r}, ..) raised {type(e).__name__}, want TypeError")
    if [int(r) for r in Rule62] != [1, 2, 3, 4, 5, 6]:
        issues.append(f"Rule62 must mirror §4.2's six table rows, got {[int(r) for r in Rule62]}")
    # Guarded: a broken `__reduce__` RAISES on load; unguarded, that ends the
    # section at `FAIL: ... (raised ...)` (#682) and loses its other checks.
    probe = NonCanonicalItem(Rule62.SHORTEST_FORM, "probe")
    try:
        clone = pickle.loads(pickle.dumps(probe))
    except Exception as e:
        issues.append(f"NonCanonicalItem does not pickle round-trip: {type(e).__name__}: {e}")
    else:
        if clone.rule is not Rule62.SHORTEST_FORM or str(clone) != str(probe):
            issues.append(f"NonCanonicalItem does not pickle round-trip: {clone.rule!r}, {clone}")

    # --- `reject_floats_and_tags` is §6.2 rule 4 ONLY, and that scope is
    # --- load-bearing rather than incidental.
    #
    # §4.2 orders rule 4 ahead of the repeated-key rule because BOTH reader
    # architectures it admits enforce rule 4 by a walk of this kind, outside
    # the §4.3 step-4 re-encode. Rules 2 and 3 are the opposite case, so §4.2
    # leaves their order against rules 4 and 5 UNSPECIFIED -- and a walk that
    # folded them in would report rule 2 or 3 where `decode_manifest` reports
    # the repeat, introducing in the other direction exactly the divergence
    # this function exists to remove.
    #
    # This is the pin the `top__non_shortest` corpus row used to be. That row
    # required every reader to report the repeat for a body breaking rule 3
    # AND rule 5, which §4.2 says "may be reported as either" -- so it failed
    # a conformant byte-retaining reader. The scope is a property of THIS
    # implementation, so it belongs in a local assertion (#618 review).
    for label, raw in [
        # {"a": 1} with a non-shortest-form head on the value (rule 3).
        ("rule 3 non-shortest head", bytes([0xA1, 0x61, 0x61, 0x18, 0x01])),
        # {"a": _"x"} -- an indefinite-length text string (rule 2).
        ("rule 2 indefinite string", bytes([0xA1, 0x61, 0x61, 0x7F, 0x61, 0x78, 0xFF])),
        # An indefinite-length map, which the walk must scan THROUGH.
        ("rule 2 indefinite map", bytes([0xBF, 0x61, 0x61, 0x01, 0xFF])),
    ]:
        try:
            reject_floats_and_tags(raw)
        except NonCanonicalItem as e:
            issues.append(
                f"reject_floats_and_tags is rule-4 ONLY, but {label} was rejected as "
                f"rule {e.rule}: folding rules 2 and 3 into this walk reports them "
                f"where §4.2 requires the repeat, an ordering §4.2 leaves unspecified"
            )

    # The positive direction, so the three cases above cannot pass by the walk
    # having stopped checking anything at all.
    for label, raw in [
        ("float in a value", bytes([0xA1, 0x61, 0x61, 0xF9, 0x43, 0x00])),
        ("tag in a value", bytes([0xA1, 0x61, 0x61, 0xC1, 0x01])),
        ("float in a KEY", bytes([0xA1, 0xF9, 0x43, 0x00, 0x01])),
        ("tag nested in an array", bytes([0xA1, 0x61, 0x61, 0x81, 0xC1, 0x01])),
    ]:
        try:
            reject_floats_and_tags(raw)
            issues.append(f"reject_floats_and_tags must reject a {label} as rule 4")
        except NonCanonicalItem as e:
            if e.rule != 4:
                issues.append(f"{label}: reported rule {e.rule}, expected 4")

    # --- THE point: duplicates and wire order survive the scan
    dup = bytes([0xA2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02])   # {"a":1,"a":2}
    entries, end = _scan_map_entries(dup, 0)
    if len(entries) != 2:
        issues.append(f"duplicate-key map: {len(entries)} entries, expected 2 (a dict gives 1)")
    if end != len(dup):
        issues.append(f"duplicate-key map: end {end}, expected {len(dup)}")

    noncanon = bytes([0xA2, 0x62, 0x7A, 0x7A, 0x01, 0x61, 0x61, 0x02])  # {"zz":1,"a":2}
    entries, _ = _scan_map_entries(noncanon, 0)
    keys = [noncanon[ks:ke] for (ks, ke), _ in entries]
    if keys != [b"\x62zz", b"\x61a"]:
        issues.append(f"wire order not preserved: {keys!r}")

    # --- _check_canonical_item: the §4.2 five-rule table, row by row.
    # Rules 1 and 5 are NOT enforced inside an unknown subtree; 2, 3, 4 are.
    for label, raw in [("rule 1 key order", noncanon), ("rule 5 duplicate key", dup)]:
        try:
            _check_canonical_item(raw, 0)
        except ValueError as e:
            issues.append(f"{label} must be ACCEPTED inside an unknown subtree, got: {e}")

    # Each row carries the §4.2-table rule number it must report, or
    # `None` for the four properties that carry no number. Before #614's
    # review this loop asserted only "some ValueError" while every label
    # already spelled its rule out, so the numbers were prose: demoting
    # `NonCanonicalItem(4, "CBOR tag")` to rule 2 left the ENTIRE suite at
    # exit 0 with all 26 sections green. Four of these shapes -- both
    # indefinite tstr/bstr/array rows and the non-shortest map length --
    # appear in no corpus, so this is the only place their rule number is
    # pinned at all.
    for label, raw, want_rule in [
        ("rule 2 indefinite map", bytes([0xBF, 0x61, 0x61, 0x01, 0xFF]), 2),
        (
            "rule 2 indefinite tstr",
            bytes([0xA1, 0x61, 0x61, 0x7F, 0x61, 0x78, 0xFF]),
            2,
        ),
        (
            "rule 2 indefinite bstr",
            bytes([0xA1, 0x61, 0x61, 0x5F, 0x41, 0xAA, 0xFF]),
            2,
        ),
        ("rule 2 indefinite array", bytes([0xA1, 0x61, 0x61, 0x9F, 0x01, 0xFF]), 2),
        ("rule 3 non-shortest int", bytes([0xA1, 0x61, 0x61, 0x18, 0x01]), 3),
        ("rule 3 non-shortest map length", bytes([0xB8, 0x01, 0x61, 0x61, 0x01]), 3),
        ("rule 4 float", cbor2.dumps({"a": 1.5}), 4),
        ("rule 4 tag", cbor2.dumps(cbor2.CBORTag(24, b"x")), 4),
        # 0x63 = major 3 (tstr), length 3 -- but only 2 bytes follow. An
        # oversized length claim must not silently return a bogus
        # out-of-buffer offset (the bug the string-overrun check fixed).
        ("bounds-check truncated tstr", bytes([0x63, 0x61, 0x62]), None),
        # 0x61 = major 3 (tstr), length 1; 0xFF is never a valid standalone
        # UTF-8 byte (RFC 3629) -- regression pin for the UTF-8 gap: it used
        # to reach `cbor2.loads`, which raised on it, before this scanner
        # took over the `unknown`-subtree path and stopped checking it.
        ("invalid-UTF-8 text string", bytes([0x61, 0xFF]), None),
        # 0xF8 0x14 = major 7 (simple value), ai=24 (one-byte argument
        # follows), argument byte 0x14 = 20 -- the extended-form, redundant
        # re-encoding of `false` (canonical form is the single byte 0xF4).
        # Regression pin for #592's major-7 restriction.
        ("non-canonical extended-form false (0xF8 0x14)", bytes([0xF8, 0x14]), None),
        # 0xF7 = major 7, ai=23 = "undefined". An ordinary CBOR item a
        # future writer could emit; Rust's major-7 value space is limited
        # to false/true/null. Pin for the same restriction (#592).
        ("major-7 undefined (0xF7)", bytes([0xF7]), None),
    ]:
        try:
            _check_canonical_item(raw, 0)
            issues.append(f"{label} must be REJECTED, was accepted")
        except NonCanonicalItem as e:
            if want_rule is None:
                issues.append(
                    f"{label} carries no §6.2/§4.2 rule number, but was raised as "
                    f"NonCanonicalItem(rule={e.rule}) -- only the five numbered-rule "
                    "checks may use that type"
                )
            elif e.rule != want_rule or type(e.rule) is not Rule62:
                issues.append(f"{label}: expected rule {want_rule}, got {e.rule}: {e}")
        except ValueError as e:
            if want_rule is not None:
                issues.append(
                    f"{label}: expected NonCanonicalItem(rule={want_rule}), got a "
                    f"non-numbered {type(e).__name__}: {e}"
                )

    # --- Positive controls for the major-7 restriction above: false/true/
    # --- null must each still be ACCEPTED, so the restriction added for
    # --- #592 could not have been over-tightened without this catching it.
    for label, raw in [
        ("false (0xF4)", bytes([0xF4])),
        ("true (0xF5)", bytes([0xF5])),
        ("null (0xF6)", bytes([0xF6])),
    ]:
        try:
            _check_canonical_item(raw, 0)
        except ValueError as e:
            issues.append(f"{label} must be ACCEPTED, got: {e}")

    # --- walk_body PARKS a rule-4 fault behind a later well-formedness
    # --- fault. `docs/vault-format.md` §4.2 makes well-formedness the
    # --- precondition for both report orderings, so a body that is not
    # --- well-formed is reported as that "whatever else the body also
    # --- breaks" -- including a tag or float EARLIER in byte order. This is
    # --- a property of this implementation's traversal, asserted locally
    # --- rather than through a corpus row, because a corpus row would claim
    # --- it of every conformant reader (#618's review drew that line).
    # Each row carries the byte OFFSET of its well-formedness fault. Without
    # it, `except MalformedCbor: parked += 1` credited ANY well-formedness
    # rejection as proof of parking -- a walk broken so that it rejected the
    # leading 0x82 array head would have satisfied all three rows (PR #689
    # review; the same "a token-less row must not pass on any rejection"
    # lesson #679 applied to Section VT).
    _PARKING_CASES = (
        ("tag then undefined", bytes([0x82, 0xC2, 0x41, 0x01, 0xF7]), 4),
        ("float then undefined", bytes([0x82, 0xF9, 0x00, 0x00, 0xF7]), 4),
        ("tag then bad chunk", bytes([0x82, 0xC2, 0x41, 0x01, 0x5F, 0x5F, 0x41, 0x61, 0xFF, 0xFF]), 5),
    )
    _RULE4_CASES = (
        ("tag alone", bytes([0xC2, 0x41, 0x01])),
        ("float alone", bytes([0xF9, 0x00, 0x00])),
    )
    parked = 0
    for label, raw, want_offset in _PARKING_CASES:
        try:
            walk_body(raw)
        except MalformedCbor as e:
            # Anchored on the offset PHRASING, not a bare substring: the two
            # message shapes are "... at offset 4 (ai=23)" and "... at 5", and
            # a plain `str(4) in str(e)` matches the "4" in "RFC 8949" on
            # every message this module emits.
            if not re.search(rf"\bat (?:offset )?{want_offset}\b", str(e)):
                issues.append(
                    f"walk_body {label}: rejected as malformed but the message does not "
                    f"name offset {want_offset} (the LATER fault this row parks behind): {e}"
                )
            else:
                parked += 1
        except NonCanonicalItem as e:
            issues.append(f"walk_body {label}: reported rule {e.rule} where §4.2 requires the well-formedness fault")
        else:
            issues.append(f"walk_body {label}: accepted a body that is not well-formed")

    # --- and it still reports rule 4 when the body IS well-formed, so the
    # --- check above cannot pass by rejecting everything.
    rule4_seen = 0
    for label, raw in _RULE4_CASES:
        try:
            walk_body(raw)
        except NonCanonicalItem:
            rule4_seen += 1
        except MalformedCbor as e:
            issues.append(f"walk_body {label}: reported {e} where rule 4 is the only fault")
        else:
            issues.append(f"walk_body {label}: accepted a rule-4 body")

    # --- FLOORS, and they are ABSOLUTE CONSTANTS rather than `len(...)` of the
    # --- tables above. Both counters are derived from execution, which says
    # --- nothing if the table they iterate was emptied -- and a floor written
    # --- `parked != len(_PARKING_CASES)` is emptied along WITH it (0 != 0 is
    # --- False). Measured: the `len()` form was written first and an emptied
    # --- `_PARKING_CASES` still returned ok=True, printing "(0 parked, ...)".
    # --- That is the very fail-open this floor exists to close, committed
    # --- inside the fix for it -- the shape `MIN_SCANNED_CODEC_MODULES`
    # --- already closes for Section VT check 3 (PR #689 review).
    if parked != MIN_PARKING_CASES:
        issues.append(
            f"parking check ran {parked} case(s), floor is {MIN_PARKING_CASES}"
        )
    if rule4_seen != MIN_RULE4_CONTROL_CASES:
        issues.append(
            f"rule-4 control ran {rule4_seen} case(s), floor is {MIN_RULE4_CONTROL_CASES}"
        )

    if issues:
        return False, issues
    return True, [f"PASS  CBOR scanner unit coverage ({parked} parked, {rule4_seen} rule-4)"]


# `_check_no_duplicate_keys` (a `pass`-bodied no-op asserting that the
# canonical re-encode check alone provides duplicate-key protection) was
# deleted here (#592). Every sentence in its docstring was true and the
# conclusion was still wrong for an `unknown` subtree: collapse-then-mismatch
# is a REJECTION mechanism, while §4.2 requires ACCEPTANCE plus verbatim
# reproduction of a duplicate key inside such a subtree. Its two call sites
# (`py_decode_record`, `py_decode_contact_card`) relied on nothing it did --
# removing the call changes no behaviour in either decoder. The actual
# duplicate-key protection now comes from two different places depending on
# the decoder: `py_decode_record` (`codec/record.py`) rejects a repeated key,
# known or unknown, in each of the three maps it interprets -- the record
# itself and each field through a `seen` set, the `fields` map through its
# already-decoded names -- checked as each entry is read, in wire order
# (#641), and never inside an unknown value's subtree, while
# `py_decode_contact_card` (which has no `unknown` bag at
# all -- it rejects every unrecognised key outright) is still protected by
# its own re-encode-and-compare, exactly as the deleted docstring argued --
# correctly, in that one decoder's case.
