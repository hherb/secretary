"""Section VT check 4b -- mechanism A: the wire-order dispatch must be TOTAL.

The companion to check 4 (`value_type_structure.py`) for decoders that check
in WIRE order rather than schema order. Split out of that file (#683) so it
stays under the 500-line split threshold; a verbatim move, and this check's
LIMITS paragraph moved with it so the two sit in one file.

=============================================================================
LIMITS -- what this rule does NOT cover
=============================================================================

CHECK 4b IS BEHAVIOURAL, so an aliased or restructured dispatch cannot evade
it -- but it proves only that the dispatch has an ARM for each declared key,
never that the arm checks the right property.
"""

from __future__ import annotations

from conformance_lib.sections.value_type_structure import CODEC_ROOT, _literal_key_sets


def dispatch_totality_issues() -> list[str]:
    """Check 4b -- `record.py`'s dispatches have an arm for every declared key.

    `py_decode_record` checks values in WIRE order, not schema order, so a
    `*_VALUE_CHECKS` table would be the wrong shape for it. Its guarantee is
    a TOTAL dispatch instead: `check_record_value` / `check_field_value` end
    in an `else` that raises `UncheckedKnownKey`, a `RuntimeError` kept out of
    `conformance_lib.rejection`'s verdict allowlist so the differential replay
    scores it a harness failure rather than a rejection (#641's M8).

    #669 does not refactor any of that -- this check starts ENFORCING it.
    Behavioural, so an aliased or restructured dispatch cannot evade it; it
    proves only that an arm EXISTS for each key, never that the arm checks the
    right property.

    Since #698 it also covers `codec/card.py`'s `check_card_value`, the
    SECOND producer of this pattern. That function shipped with the mechanism
    and without the probe, and said so in its own docstring -- which is this
    repo's own lesson about a totality check proving nothing about the
    fall-through, restated one slice later in a new file. `card.py` reuses
    `record_rules.UncheckedKnownKey`, so the same `RuntimeError` keeps it out
    of the verdict allowlist.
    """
    from conformance_lib.codec.card import KNOWN_CARD_KEYS, check_card_value
    from conformance_lib.codec.record_rules import (
        UncheckedKnownKey,
        check_field_value,
        check_record_value,
    )

    issues: list[str] = []
    sets = _literal_key_sets(CODEC_ROOT / "record.py")
    probe = object()  # Fails every type check; reaches every arm.

    for name, call in (
        ("RECORD_KNOWN_KEYS", lambda k: check_record_value(k, probe)),
        ("RECORD_FIELD_KNOWN_KEYS", lambda k: check_field_value("f", k, probe)),
    ):
        if name not in sets:
            issues.append(f"record.py:{name} does not bind a literal set of strings")
            continue
        for key in sorted(sets[name]):
            if key == "fields":
                continue  # Not a value the dispatch checks; parsed structurally.
            try:
                call(key)
            except UncheckedKnownKey:
                issues.append(
                    f"record.py: the dispatch has no arm for known key {key!r} "
                    f"(UncheckedKnownKey) -- its value would be accepted unchecked"
                )
                continue
            except Exception:  # noqa: BLE001
                continue  # Any other raise means the arm exists and ran.
            # No `else` here and an arm gutted to `pass` scored GREEN: "the call
            # returned" is not "the arm checked something". `probe` is an
            # `object()` chosen so that no correct arm can accept it (#679
            # review).
            issues.append(
                f"record.py: the arm for known key {key!r} ACCEPTED a probe that "
                f"fails every type check -- the arm exists but checks nothing"
            )

    # NEGATIVE CONTROL, and without it this whole check is vacuous.
    #
    # Every currently-declared key HAS an arm, so the `else` never fires and
    # deleting `raise UncheckedKnownKey` is invisible to the loop above --
    # measured, when this row was written as a mutation. The guarantee 4b
    # exists for is about a FUTURE key, so it has to be tested with a key that
    # is not declared: the fall-through must still raise.
    for label, call in (
        ("check_record_value", lambda k: check_record_value(k, probe)),
        ("check_field_value", lambda k: check_field_value("f", k, probe)),
    ):
        try:
            call("vt_probe_undeclared_key")
        except UncheckedKnownKey:
            continue
        except Exception as exc:  # noqa: BLE001
            issues.append(
                f"record.py: {label} answered an UNDECLARED key with "
                f"{type(exc).__name__} instead of UncheckedKnownKey; a key added to "
                f"the known set without an arm would be checked by the wrong arm"
            )
            continue
        issues.append(
            f"record.py: {label} ACCEPTED an undeclared key without raising "
            f"UncheckedKnownKey -- the fall-through that makes a missing check "
            f"unrepresentable is gone, so a future known key would be accepted unchecked"
        )

    # `codec/card.py`'s `check_card_value`, same two halves (#698 review, I8).
    for key in sorted(KNOWN_CARD_KEYS):
        try:
            check_card_value(key, probe)
        except UncheckedKnownKey:
            issues.append(
                f"card.py: the dispatch has no arm for known key {key!r} "
                f"(UncheckedKnownKey) -- its value would be accepted unchecked"
            )
            continue
        except Exception:  # noqa: BLE001
            continue
        issues.append(
            f"card.py: the arm for known key {key!r} ACCEPTED a probe that "
            f"fails every type check -- the arm exists but checks nothing"
        )
    try:
        check_card_value("vt_probe_undeclared_key", probe)
    except UncheckedKnownKey:
        pass
    except Exception as exc:  # noqa: BLE001
        issues.append(
            f"card.py: check_card_value answered an UNDECLARED key with "
            f"{type(exc).__name__} instead of UncheckedKnownKey"
        )
    else:
        issues.append(
            "card.py: check_card_value ACCEPTED an undeclared key without raising "
            "UncheckedKnownKey -- a future known key would be accepted unchecked"
        )
    return issues
