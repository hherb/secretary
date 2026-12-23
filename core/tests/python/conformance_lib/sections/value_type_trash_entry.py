"""Section VT checks 2b and 2c -- `codec/trash_entry.py`, the same M1 defect,
on a decoder no replay target reaches (#669, #685).

Split out of `value_type_discipline.py` (#683) so that file stays under the
500-line split threshold. A verbatim move: both checks assert what they
asserted before. Why this decoder is checked by CALLING it rather than by
`replay_bytes` is in that file's module docstring and in
`_trash_entry_issues` below.
"""

from __future__ import annotations

from typing import Callable

from conformance_lib.codec.manifest_encode import ENCODER_REFUSAL_PREFIX
from conformance_lib.rejection import _REJECTION_EXCEPTIONS

#: The cases `_trash_entry_issues` runs, at module scope so the census can be
#: DERIVED from them. Hand-written, this was a DECLARATION certifying itself:
#: deleting a row left its key reported "covered", and deleting the row
#: together with the decoder check it pins left the whole section green while
#: `codec/trash_entry.py` lost a real type check that nothing else in the tree
#: covers (measured with a control, #679 review).
_TRASH_ENTRY_CASES: tuple[tuple[str, object, str], ...] = (
    ("tombstoned_at_ms", True, "a CBOR bool is not a uint"),
    ("purged_at_ms", True, "a CBOR bool is not a uint"),
    ("fingerprint", "x", "a tstr is not a 32-byte bstr"),
)

#: Its two OPTIONAL keys, derived from the cases that actually run.
#: `tombstoned_at_ms` is required, so it is not part of the census's optional
#: population -- the intersection with the map's optional keys is what check 4
#: consumes.
TRASH_ENTRY_DIRECT_KEYS = frozenset(key for key, _, _ in _TRASH_ENTRY_CASES)


def _trash_entry_issues() -> tuple[list[str], int]:
    """`codec/trash_entry.py`'s integer positions reject a CBOR bool.

    This decoder is checked by CALLING it, not by `replay_bytes`, and the
    reason is structural rather than a convenience: Section P and the
    required-key probe are its only callers, and the manifest replay path goes
    through `codec/manifest_decode.py` instead. No replay target reaches it, so
    no committed seed can pin it and the differential replay cannot see it --
    which is why its copy of the bool defect survived #641 untouched.

    Both its `tombstoned_at_ms` (required) and `purged_at_ms` (optional)
    positions accepted a boolean before #669; Rust's `take_u64` rejects both.
    `fingerprint` is covered too, since the census requires a case for every
    optional key and a bstr position is the other half of the same map.
    """
    import cbor2

    from conformance_lib.codec.trash_entry import py_decode_trash_entry

    base = {
        "block_uuid": bytes(16),
        "tombstoned_at_ms": 5,
        "tombstoned_by": bytes(16),
        "fingerprint": bytes(32),
        "purged_at_ms": 7,
    }

    issues: list[str] = []

    # The control first: the base body must round-trip, or every rejection
    # below would be satisfied by a decoder that rejects everything.
    try:
        py_decode_trash_entry(cbor2.dumps(base, canonical=True))
    except Exception as exc:  # noqa: BLE001 -- any raise at all fails the control
        issues.append(
            f"trash_entry control: the all-valid entry must decode, got "
            f"{type(exc).__name__}: {exc}"
        )

    # Counted per case decoded, not `len(_TRASH_ENTRY_CASES)`: a declared
    # count let a gutted loop print `PASS 2b` unchanged (#687).
    trash_checked = 0
    for key, bad, why in _TRASH_ENTRY_CASES:
        entry = dict(base)
        entry[key] = bad
        trash_checked += 1
        try:
            py_decode_trash_entry(cbor2.dumps(entry, canonical=True))
        except _REJECTION_EXCEPTIONS:
            continue
        except Exception as exc:  # noqa: BLE001
            # "could not measure" is not "measured and fine". A class outside
            # `conformance_lib.rejection`'s verdict allowlist is this script
            # failing, not the decoder rejecting -- the split `diff_replay.py`
            # makes for every other decoder (#595), which this check had
            # collapsed back together (#679 review).
            issues.append(
                f"trash_entry {key} := {bad!r}: raised {type(exc).__name__}, which is a "
                f"HARNESS failure, not a rejection verdict: {exc}"
            )
            continue
        issues.append(
            f"trash_entry {key} := {bad!r}: must be REJECTED ({why}); "
            f"Rust's parse_trash_entry rejects it"
        )
    return issues, trash_checked


def _shareable_tag_body() -> bytes:
    """A single-key map: an unknown key holding `tag28([tag29(0)])`.

    `walk_body` is a byte-level pass ahead of any interpretation, so this
    body need not be a valid `TrashEntry` otherwise -- the rule-4 fault must
    be found and reported before any required-field check ever runs.
    """
    import cbor2

    return (
        bytes([0xA1])
        + cbor2.dumps("zz_future", canonical=True)
        + bytes([0xD8, 0x1C, 0x81, 0xD8, 0x1D, 0x00])
    )


#: The body(ies) `_trash_entry_shareable_tag_issues` exercises. A tuple, like
#: `_TRASH_ENTRY_CASES` above, so a row dropped here is a row the loop below
#: does not run -- and `PASS 2c`'s count must come from that loop actually
#: running each one, not from `len()` of this table (#685 review: the first
#: version's `PASS 2c` was a hardcoded string, invisibly deletable).
_SHAREABLE_TAG_BODIES: tuple[tuple[str, Callable[[], bytes]], ...] = (
    ("shareable-tag body (tags 28/29)", _shareable_tag_body),
)


def _trash_entry_shareable_tag_issues() -> tuple[list[str], int]:
    """`codec/trash_entry.py` no longer hands a shareable-tag body to
    `cbor2.loads` before checking rule 4 (#685).

    `cbor2.loads` resolves CBOR tags 28 (shareable) and 29 (sharedref) into a
    genuinely CYCLIC Python list and strips both tags on the way, so a body
    carrying `tag28([tag29(0)])` under an unknown key made the recursive
    `_reject_floats_and_tags_py` walk a cycle and raise `RecursionError` -- a
    harness failure, not a verdict. Separately, tag 28 ALONE is stripped
    before that walk ever sees it, so it was never reported as rule 4 at
    all. `codec/manifest_decode.py` was immune to both: it never
    `cbor2.loads`s the whole body, only scans byte spans and keeps unknown
    subtrees raw.

    No replay target reaches `codec/trash_entry.py` (see
    `value_type_discipline.py`'s docstring), so this is the only pin for it,
    and "rejected somehow" is not enough: it must be `NonCanonicalItem`
    naming rule 4 and the tag -- not a `RecursionError`, and not an
    `ENCODER_REFUSAL_PREFIX` writer-side refusal answering for the reader
    (#600/#608's backstop direction).

    Returns `(issues, checked)`, `checked` counted INSIDE the loop that runs
    each body -- not `len(_SHAREABLE_TAG_BODIES)` -- so the count on
    `PASS 2c` is a property of what this function actually ran, the same
    shape `PASS 2b`'s `trash_checked` already has.
    """
    from conformance_lib.codec.scanner import NonCanonicalItem
    from conformance_lib.codec.trash_entry import py_decode_trash_entry

    issues: list[str] = []
    checked = 0
    for label, build in _SHAREABLE_TAG_BODIES:
        # `build()` inside the `try`, and `checked` incremented only once a
        # body exists: a raise from the builder used to escape this helper,
        # the section driver and `main()` with no `FAIL:` line at all — #682's
        # shape — while the count had already moved (PR #689 review).
        try:
            body = build()
            checked += 1
            py_decode_trash_entry(body)
        except NonCanonicalItem as exc:
            if exc.rule != 4:
                issues.append(
                    f"trash_entry {label}: rejected as rule {exc.rule}, want "
                    f"rule 4 (a CBOR tag): {exc}"
                )
            if "tag" not in str(exc).lower():
                issues.append(
                    f"trash_entry {label}: rejected as rule 4, but the "
                    f"message does not name a tag: {exc}"
                )
        except RecursionError as exc:
            issues.append(
                f"trash_entry {label}: raised RecursionError (#685) -- cbor2 "
                f"resolved tags 28/29 into a cyclic value before rule 4 "
                f"could see it; a harness failure, not a verdict: {exc}"
            )
        except Exception as exc:  # noqa: BLE001
            detail = str(exc)
            if detail.startswith(ENCODER_REFUSAL_PREFIX):
                issues.append(
                    f"trash_entry {label}: answered by the ENCODER "
                    f"({detail!r}); this check asserts the READER rejects "
                    f"it as rule 4"
                )
            else:
                issues.append(
                    f"trash_entry {label}: raised {type(exc).__name__}, not "
                    f"a rule-4 NonCanonicalItem: {exc}"
                )
        else:
            issues.append(
                f"trash_entry {label}: must be REJECTED as rule 4 (a CBOR "
                f"tag); it was ACCEPTED"
            )
    return issues, checked
