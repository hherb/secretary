"""Span-recording CBOR scanner (§4.2 forward-compat subtree support).

`cbor2.loads` decodes a map into a `dict`, which COLLAPSES duplicate keys
and cannot reproduce them. §4.2 requires an `unknown` subtree to be
retained and re-emitted VERBATIM, duplicates included, so the forward-compat
paths scan for BYTE SPANS instead of decoding to Python objects.

`_check_canonical_item` is the encoding-level canonicality check: indefinite
lengths and non-shortest-form heads are rejected at every nesting level.
"""

from __future__ import annotations

from enum import IntEnum
from typing import Callable

from conformance_lib.codec.cbor_faults import MalformedCbor, require_false_true_or_null, require_utf8

# ---------------------------------------------------------------------------
# Span-recording CBOR scanner (§4.2 forward-compat subtree support)
# ---------------------------------------------------------------------------
# `cbor2.loads` decodes a CBOR map into a `dict`, which COLLAPSES duplicate
# keys and cannot reproduce them.  `docs/vault-format.md` §4.2 makes it a
# reader MUST to reproduce an unknown subtree's entry order *and* its
# repeated entries, so a `dict`-based reader is structurally non-conformant:
# it rejects (via the §4.3 step-4 byte comparison) manifests the Rust
# decoder accepts.  See #592, and
# `core/src/vault/manifest/decode/tests/shapes.rs`'s
# `unknown_subtree_tolerates_key_order_and_duplicates_but_not_encoding`.
#
# These four functions are the conformant alternative: they record BYTE
# SPANS into the input rather than decoding, so a subtree can be re-emitted
# verbatim.  A `Span` is a `(start, end)` offset pair -- never a copy.

CBOR_BREAK = 0xFF          # RFC 8949 §3.2.1: the "break" stop code.
CBOR_AI_INDEFINITE = 31    # RFC 8949 §3: additional info 31 == indefinite.


class Rule62(IntEnum):
    """vault-format §4.2's per-rule table, row for row (#615). Only 2, 3, 4
    are raised as `NonCanonicalItem`: 1 and 5 are unenforced inside an
    unknown subtree, 6 is reported as the well-formedness fault."""
    MAP_KEY_ORDER = 1
    DEFINITE_LENGTHS = 2
    SHORTEST_FORM = 3
    NO_FLOATS_NO_TAGS = 4
    NO_DUPLICATE_KEYS = 5
    NESTING_DEPTH = 6


class NonCanonicalItem(ValueError):
    """A crypto-design §6.2 NUMBERED-rule violation found by
    `_check_canonical_item`.

    Carries the rule number as a STRUCTURED attribute so a caller
    discriminates on `.rule` rather than on the message text (#604).  A
    substring match on `"rule 2:"` is blind to everything AROUND the
    fragment: it keeps passing when the message is reworded into something
    that no longer means rule 2, and keeps passing when a DIFFERENT check
    grows a message containing the same fragment.  That is the fragility
    #608's review diagnosed on the encoder side.

    **Which document numbers these rules.**  The numbers follow
    `docs/vault-format.md` §4.2's per-rule table, NOT crypto-design §6.2's
    prose, and the two differ on exactly the point this scanner raises
    most.  §6.2 rule 4 reads "No tags, no floats, **no indefinite-length
    items**", so by §6.2's own text an indefinite item violates rules 2
    AND 4; §4.2's table row 4 is spelled "no tags, no floats" and leaves
    indefinite lengths to row 2.  This class follows the TABLE, because
    the table is what states the per-rule enforcement split a reader
    implements.  Without this paragraph a clean-room implementer reading
    §6.2 literally would classify an indefinite item as rule 4 and Section
    MCC would report a divergence against a CONFORMANT reader (#614
    review).

    Defined in this module, beside its raise sites, so the number in the
    attribute and the number in the rendered message are composed from one
    source at construction and `rule` appears once per raise.  `.rule` is
    read-only for the same reason: a data descriptor wins over the
    instance `__dict__` every `BaseException` carries, so `e.rule = 9`
    raises rather than drifting from the message this class built from it.

    Subclasses `ValueError` deliberately: `conformance_lib.rejection`'s
    allowlist already admits `ValueError` as "this input is
    non-conformant", so every existing caller keeps scoring these as a
    verdict rather than as a harness failure.  That base class is a
    cross-cutting contract -- `diff_replay.py`'s reject-vs-error split
    keys on it too -- and Section CS asserts it, because losing it turns
    every scanner rejection into a harness failure.

    Only the five NUMBERED-rule raises use this type.  Every well-formedness
    raise in this module is `cbor_faults.MalformedCbor` (#641), which carries
    the `malformed_cbor` token; the two type checks in `_scan_map_entries` and
    `_scan_array_items` stay plain `ValueError`, because a map where a map was
    required is not a well-formedness fault.
    """

    def __init__(self, rule: Rule62, detail: str) -> None:
        # TypeError, not ValueError: the rejection allowlist would score the
        # latter as a verdict and hide this programming error.
        if type(rule) is not Rule62:
            raise TypeError(f"NonCanonicalItem rule must be a Rule62 member, got {rule!r}")
        super().__init__(f"rule {int(rule)}: {detail}")
        self._rule = rule
        self._detail = detail

    @property
    def rule(self) -> Rule62:
        """The §4.2-table rule number, read-only (see the class docstring)."""
        return self._rule

    # The §4.2-table rule number is per-instance, so the token is derived
    # per-instance too -- the only class here that needs a property rather
    # than a class attribute. Rules 2, 3 and 4 are the only numbers this
    # type is ever constructed with from the manifest path.
    @property
    def token(self) -> str:
        return {
            Rule62.DEFINITE_LENGTHS: "rule2_indefinite_length",
            Rule62.SHORTEST_FORM: "rule3_non_shortest_form",
            Rule62.NO_FLOATS_NO_TAGS: "rule4_tag_or_float",
        }.get(self._rule, "")

    def __reduce__(self):
        # `BaseException.__reduce__` returns `(cls, self.args)`, and
        # `self.args` here is the single COMPOSED message -- so the default
        # breaks `copy` and `pickle` for any exception whose `__init__`
        # takes more than that message.  No consumer crosses a process
        # boundary with one of these today (Section DET's subprocesses
        # marshal JSON text), but this package does spawn subprocesses.
        return (type(self), (self._rule, self._detail))


class DuplicateMapKey(ValueError):
    """A map this reader INTERPRETS carries the same key twice (§6.2 rule 5).

    A structured discriminator, for the reason `NonCanonicalItem` is one:
    a section that keys on message text is satisfied by any rejection
    whose wording happens to overlap, which is the substring trap #608's
    review found on this corpus family's encoder side.  Section MPR needs
    to tell "the reader reported the repeat" apart from "the reader
    interpreted the second copy and rejected its type", and both are
    `ValueError`s carrying the key name.

    Scoped to maps the reader interprets. A repeat inside a forward-compat
    `unknown` subtree is ACCEPTED -- §4.2's table marks rule 5 unenforced
    there -- so this type is never raised for one, and
    `_check_canonical_item` deliberately does not look.

    `key` and `label` are read-only, and the rendered message is composed
    from them at construction, so the two cannot drift; `__reduce__` is
    explicit for the same reason `NonCanonicalItem` needs one -- the
    default returns `(cls, self.args)` and `args` here is the single
    composed message, which this `__init__` cannot be reconstructed from.

    Subclasses `ValueError` deliberately: `conformance_lib.rejection`'s
    `_REJECTION_EXCEPTIONS` allowlist keys on that base, and `diff_replay.py`
    imports that same tuple rather than listing its own -- one allowlist with
    two consumers, not two independent checks -- so every existing caller
    keeps scoring these as a verdict rather than as a harness failure.
    Section CS asserts the base class for this type and `NonCanonicalItem`
    alike; losing it makes Section CS RAISE, a bare `raised ...` FAIL (#682).
    """

    # One token for the whole class: a duplicate map key is always the same
    # §6.2 rule 5 violation regardless of which map it was found in.
    token = "duplicate_map_key"

    def __init__(self, label: str, key: str) -> None:
        super().__init__(f"duplicate {label} key: {key!r}")
        self._label = label
        self._key = key

    @property
    def key(self) -> str:
        """The repeated key's name, read-only."""
        return self._key

    @property
    def label(self) -> str:
        """The map the repeat was found in, read-only."""
        return self._label

    def __reduce__(self):
        return (type(self), (self._label, self._key))


def _decode_head(buf: bytes, pos: int) -> tuple[int, int, int | None, int]:
    """Decode the CBOR head at `pos` (RFC 8949 §3).

    Returns `(major, ai, arg, head_len)`.  `arg` is None for the
    indefinite-length form; `head_len` counts the initial byte plus any
    argument bytes.
    """
    if pos >= len(buf):
        raise MalformedCbor(f"truncated CBOR head at offset {pos}")
    ib = buf[pos]
    major, ai = ib >> 5, ib & 0x1F
    if ai < 24:
        return major, ai, ai, 1
    if ai == 24:
        n = 1
    elif ai == 25:
        n = 2
    elif ai == 26:
        n = 4
    elif ai == 27:
        n = 8
    elif ai == CBOR_AI_INDEFINITE:
        # RFC 8949 §3.2: the indefinite-length form (ai=31) is legal only for
        # majors 2/3/4/5 (byte string, text string, array, map); major 7's
        # ai=31 is a distinct thing -- the "break" stop code -- which
        # _scan_item / _scan_map_entries detect by reaching it, not by
        # decoding it as a head, so it must stay permitted here.
        if major not in (2, 3, 4, 5, 7):
            raise MalformedCbor(
                f"RFC 8949 §3.2: indefinite-length form is not valid for "
                f"major type {major} at offset {pos}"
            )
        return major, ai, None, 1
    else:
        raise MalformedCbor(f"reserved additional-info {ai} at offset {pos}")
    if pos + 1 + n > len(buf):
        raise MalformedCbor(f"truncated {n}-byte argument at offset {pos}")
    return major, ai, int.from_bytes(buf[pos + 1 : pos + 1 + n], "big"), 1 + n


def _scan_item(buf: bytes, pos: int, visit: Callable[[bytes, int], None] | None = None) -> int:
    """Return the offset one past the single CBOR item starting at `pos`.

    Structure only -- indefinite-length forms scan successfully here and are
    rejected by `_check_canonical_item`, because the two are different rules
    (§4.2 table rows 2 and 5 have opposite verdicts).

    `visit`, when given, is called with `(buf, offset)` for every item this
    traversal reaches -- the root, every array element, and every map KEY as
    well as every map value, at every depth.  It exists so a whole-body rule
    can be expressed as a predicate over items instead of as a second copy of
    this traversal; `reject_floats_and_tags` is the one caller.  Chunks of an
    indefinite-length string are deliberately not visited: they are fragments
    of one major-2/3 item, never a tag or a float, and the item itself is.
    """
    if visit is not None:
        visit(buf, pos)
    major, ai, arg, head = _decode_head(buf, pos)
    p = pos + head

    if major in (0, 1):                       # uint / negative int
        return p
    if major == 7:                            # simple value / float
        if ai == CBOR_AI_INDEFINITE:
            raise MalformedCbor(f"unexpected break at offset {pos}")
        return p
    if major in (2, 3):                       # byte string / text string
        if arg is None:                       # indefinite: definite chunks to break
            while True:
                if p >= len(buf):
                    raise MalformedCbor("unterminated indefinite-length string")
                if buf[p] == CBOR_BREAK:
                    return p + 1
                cmaj, _, carg, chead = _decode_head(buf, p)
                if cmaj != major or carg is None:
                    raise MalformedCbor(f"bad chunk in indefinite-length string at {p}")
                p += chead + carg
        if p + arg > len(buf):
            raise MalformedCbor(f"string length {arg} overruns buffer at offset {pos}")
        return p + arg
    if major in (4, 5):                       # array / map
        per = 1 if major == 4 else 2
        if arg is None:
            while True:
                if p >= len(buf):
                    raise MalformedCbor("unterminated indefinite-length array/map")
                if buf[p] == CBOR_BREAK:
                    return p + 1
                for _ in range(per):
                    p = _scan_item(buf, p, visit)
        for _ in range(arg * per):
            p = _scan_item(buf, p, visit)
        return p
    if major == 6:                            # tag
        if arg is None:
            # Unreachable: `_decode_head` already rejects ai=31 (indefinite)
            # for every major outside (2, 3, 4, 5, 7), so a major-6 (tag)
            # head with ai=31 never reaches this point -- it raises inside
            # `_decode_head` first. Kept as defence in depth so this
            # primitive does not depend on a caller's validation.
            raise MalformedCbor(f"indefinite-length tag at offset {pos}")
        return _scan_item(buf, p, visit)
    raise MalformedCbor(f"unreachable CBOR major type {major}")


def _reject_rule4_head(major: int, ai: int, off: int) -> None:
    """Raise if a decoded CBOR head is a tag or a float (§6.2 rule 4).

    ONE implementation, with three callers: `reject_floats_and_tags`'s
    whole-body walk, `_check_canonical_item`'s per-value check, and (#641)
    `well_formed._rule4_at`, which `walk_body` uses to remember the first tag
    or float. They apply the rule at different times and for different
    reasons, but it is the same rule, and hand-copies of it are how they
    drift -- the more so now that a walk runs first on FOUR paths (manifest,
    record, trash entry (#666) and contact card (#691)) and would mask a
    divergence in the per-value copy on every one of them.
    """
    if major == 6:
        raise NonCanonicalItem(Rule62.NO_FLOATS_NO_TAGS, f"CBOR tag at offset {off}")
    if major == 7 and ai in (25, 26, 27):   # float16 / float32 / float64
        raise NonCanonicalItem(Rule62.NO_FLOATS_NO_TAGS, f"float at offset {off}")


def reject_floats_and_tags(buf: bytes, pos: int = 0) -> None:
    """Enforce crypto-design §6.2 rule 4 over the WHOLE body, before any key
    is interpreted (`docs/vault-format.md` §4.2's precedence paragraph, #618).

    The clean-room twin of `core/src/vault/canonical`'s
    `reject_floats_and_tags`, which `decode_manifest` runs on the parsed tree
    before `parse_manifest_map` -- keys as well as values, forward-compat
    `unknown` subtrees included.

    **Rule 4 ONLY, and that scope is load-bearing rather than incidental.**
    §4.2 orders rule 4 ahead of the repeated-key rule because BOTH reader
    architectures it admits enforce rule 4 by a walk of this kind, outside
    the §4.3 step-4 re-encode.  Rules 2 and 3 are the opposite case: a
    normalising reader can only see them AT that re-encode, i.e. after
    interpretation, so §4.2 leaves their order against rules 4 and 5
    unspecified and this walk must not pre-empt them.  Widening it to call
    `_check_canonical_item` would report rule 2 where `decode_manifest`
    reports the repeat -- introducing, in the other direction, exactly the
    divergence this function exists to remove.

    Traversal comes from `_scan_item`'s visitor rather than a second copy of
    it, so indefinite-length forms -- which this walk must SCAN THROUGH
    without rejecting, for the reason above -- are handled by the one
    implementation that already gets them right.

    Two failure exits, not one. It raises `NonCanonicalItem` with rule 4 for
    a tag or a float, and it also PROPAGATES every structural `ValueError`
    `_scan_item` / `_decode_head` raise -- truncation, a reserved
    additional-info value, an unterminated indefinite item, a bad chunk.
    Since this runs first on the manifest path, those errors now surface from
    here rather than from `_scan_map_entries`; the messages are unchanged, so
    no verdict moves. Returns `None` on a clean body.

    Section CS pins the SCOPE in both directions: rules 2 and 3 must pass
    through, tags and floats must be rejected as rule 4, including in a map
    KEY position.
    """

    def _check(b: bytes, off: int) -> None:
        major, ai, _, _ = _decode_head(b, off)
        _reject_rule4_head(major, ai, off)

    _scan_item(buf, pos, _check)


def _scan_map_entries(
    buf: bytes, pos: int
) -> tuple[list[tuple[tuple[int, int], tuple[int, int]]], int]:
    """Entry spans for the CBOR map at `pos`, plus the offset one past it.

    Each element is `((key_start, key_end), (value_start, value_end))`.
    Entry ORDER and REPEATED entries are preserved -- the two properties a
    `dict` destroys and §4.2 part (1) requires a reader to reproduce.
    """
    major, _, arg, head = _decode_head(buf, pos)
    if major != 5:
        raise ValueError(f"expected a CBOR map at offset {pos}, got major type {major}")
    p = pos + head
    out: list[tuple[tuple[int, int], tuple[int, int]]] = []
    if arg is None:
        while True:
            if p >= len(buf):
                raise MalformedCbor("unterminated indefinite-length map")
            if buf[p] == CBOR_BREAK:
                return out, p + 1
            ks = p
            ke = _scan_item(buf, p)
            ve = _scan_item(buf, ke)
            out.append(((ks, ke), (ke, ve)))
            p = ve
    for _ in range(arg):
        ks = p
        ke = _scan_item(buf, p)
        ve = _scan_item(buf, ke)
        out.append(((ks, ke), (ke, ve)))
        p = ve
    return out, p


def _scan_array_items(buf: bytes, pos: int) -> tuple[list[tuple[int, int]], int]:
    """Item spans for the CBOR array at `pos`, plus the offset one past it.

    Mirrors `_scan_map_entries` for major type 4 (array): records each
    element's `(start, end)` span rather than decoding it, so a manifest
    `blocks`/`trash` array can be walked entry by entry with each entry's
    own forward-compat subtree inspected and re-spliced, one nesting level
    below the top-level map (#585 fix round 1, Finding 1).
    """
    major, _, arg, head = _decode_head(buf, pos)
    if major != 4:
        raise ValueError(f"expected a CBOR array at offset {pos}, got major type {major}")
    p = pos + head
    out: list[tuple[int, int]] = []
    if arg is None:
        while True:
            if p >= len(buf):
                raise MalformedCbor("unterminated indefinite-length array")
            if buf[p] == CBOR_BREAK:
                return out, p + 1
            s = p
            p = _scan_item(buf, p)
            out.append((s, p))
    for _ in range(arg):
        s = p
        p = _scan_item(buf, p)
        out.append((s, p))
    return out, p


def _shortest_ai(arg: int) -> int:
    """The additional-info value RFC 8949 §4.2.1 requires for `arg`."""
    if arg < 24:
        return arg
    if arg < 0x100:
        return 24
    if arg < 0x10000:
        return 25
    if arg < 0x100000000:
        return 26
    return 27


def _check_canonical_item(buf: bytes, pos: int) -> int:
    """Enforce crypto-design §6.2 rules 2, 3 and 4 over the item at `pos`,
    plus two ordinary CBOR well-formedness properties that are NOT among
    those five numbered rules but that `cbor2.loads` / `ciborium::Value`
    each enforce IMPLICITLY at parse time by construction of their own
    output types, and which this byte-retaining scanner must therefore
    check EXPLICITLY, since it never materialises either type (#592
    findings A/B): a major-3 text string's content must be valid UTF-8
    (a `str`/`String` cannot hold anything else), and a major-7 item must
    be one of false/true/null, in its one-byte form (measured 2026-09-15:
    ciborium reads `undefined` as `null`, and the two-byte forms `f8 14`..
    `f8 17` as ordinary simple values, rather than rejecting them).  So a
    Rust decoder rejects one only by what the resulting value then fails: a
    type check where the reader interprets it (an `undefined` map key is
    `NonTextKey`), the re-encode inside an unknown subtree.  `record::decode`
    names it malformed first, through its byte walk, since #641.

    Rule 2 (definite lengths), rule 3 (shortest-form heads), rule 4 (no
    floats, no tags).  Returns the offset one past the item; raises
    `NonCanonicalItem` -- a `ValueError` subclass carrying the rule NUMBER
    as `.rule` -- on any numbered-rule violation, and `MalformedCbor` (a
    `ValueError`) on the two well-formedness properties named above plus
    the buffer-bounds check, none of which carries a §6.2 number.

    Rules 1 and 5 -- map-key order and duplicate keys -- are deliberately
    NOT checked.  `docs/vault-format.md` §4.2's table marks both unenforced
    inside a forward-compat `unknown` subtree, and the Rust decoder accepts
    both (`decode/tests/shapes.rs`'s
    `unknown_subtree_tolerates_key_order_and_duplicates_but_not_encoding`).
    Checking them here would reintroduce exactly the #592 divergence this
    scanner exists to remove.
    """
    major, ai, arg, head = _decode_head(buf, pos)
    if ai == CBOR_AI_INDEFINITE:
        raise NonCanonicalItem(Rule62.DEFINITE_LENGTHS, f"indefinite-length item at offset {pos}")
    # §6.2 rule 4, through the shared predicate `reject_floats_and_tags`
    # also calls. Placed exactly where the two hand-copied raises were: after
    # the rule-2 check and before major 7's simple-value handling, so the
    # order a body's rules are reported in does not move.
    _reject_rule4_head(major, ai, pos)
    if major == 7:
        if ai > 24:
            # Unreachable: ai in (28, 29, 30) is rejected by `_decode_head`
            # itself (reserved additional-info), and ai == 31 is caught by
            # the rule-2 check above -- so by the time control reaches
            # here, ai is always <= 24. Kept as defence in depth so this
            # primitive does not depend on a caller's validation.
            raise NonCanonicalItem(Rule62.SHORTEST_FORM, f"non-shortest simple value at offset {pos}")
        require_false_true_or_null(ai, pos)
        return pos + head
    if ai != _shortest_ai(arg):
        raise NonCanonicalItem(Rule62.SHORTEST_FORM, f"non-shortest-form head at offset {pos} (ai={ai})")
    p = pos + head
    if major in (0, 1):
        return p
    if major in (2, 3):
        if p + arg > len(buf):
            raise MalformedCbor(f"string length {arg} overruns buffer at offset {pos}")
        if major == 3:                 # RFC 8949 §3.1: text string content MUST be valid UTF-8
            require_utf8(buf, p, p + arg, pos)
        return p + arg
    per = 1 if major == 4 else 2
    for _ in range(arg * per):
        p = _check_canonical_item(buf, p)
    return p
