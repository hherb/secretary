"""Sections 3 and 3b -- signature-verify helper tamper-rejection regressions.

Section 3 exists because an earlier version of `ml_dsa_65_verify` reported
"no exception" as success and silently ACCEPTED tampered ML-DSA-65
signatures. Section 3b pins `ed25519_verify`, which relies on the same
convention in the other direction (#550). The failure direction of a broken
hybrid-verify is what both sections pin.
"""

from __future__ import annotations

from conformance_lib.primitives import ed25519_verify, ml_dsa_65_verify
from conformance_lib.tamper import _bytes_flip

# ---------------------------------------------------------------------------
# Section 3: ml_dsa_65_verify helper — direct tamper-rejection regression
# ---------------------------------------------------------------------------
#
# `pqcrypto.sign.ml_dsa_65.verify` returns True/False on a well-formed
# input pair (it does NOT raise on a tampered or invalid signature),
# whereas `cryptography`'s Ed25519.verify raises `InvalidSignature`.
# A previous version of `ml_dsa_65_verify` discarded the boolean return
# and reported "no exception" as success, silently accepting tampered
# ML-DSA signatures. The Section 2 tamper cases happen to fail at AEAD
# or Ed25519 verify before reaching ML-DSA verify, so they did not
# detect the bug. This section exercises the helper directly so any
# future regression of the same shape (re-broaden the except, drop the
# `return`, etc.) trips an in-CI failure.


def section3_ml_dsa_65_verify_regression() -> tuple[bool, list[str]]:
    """Direct round-trip + tamper checks against `ml_dsa_65_verify`.

    Locks in the post-fix contract: verify returns True on a clean sig,
    False on a sig whose bytes have been flipped, and False when the
    message has been tampered. No golden fixtures needed -- the
    keypair / signature are generated fresh inside the test so the
    suite stays deterministic against `pqcrypto`'s own keygen.
    """
    from pqcrypto.sign import ml_dsa_65

    lines: list[str] = []
    pk, sk = ml_dsa_65.generate_keypair()
    message = b"secretary-conformance ml_dsa_65 verify regression"
    sig = ml_dsa_65.sign(sk, message)

    if not ml_dsa_65_verify(pk, sig, message):
        lines.append("FAIL  ml_dsa_65_verify rejected a valid signature")
        return False, lines
    lines.append("PASS  ml_dsa_65_verify accepts a valid signature")

    tampered_sig = _bytes_flip(sig, len(sig) // 2)
    if ml_dsa_65_verify(pk, tampered_sig, message):
        lines.append(
            "FAIL  ml_dsa_65_verify accepted a tampered signature "
            "(silent-accept regression)"
        )
        return False, lines
    lines.append("PASS  ml_dsa_65_verify rejects a tampered signature")

    tampered_message = _bytes_flip(message, 0)
    if ml_dsa_65_verify(pk, sig, tampered_message):
        lines.append(
            "FAIL  ml_dsa_65_verify accepted a tampered message "
            "(silent-accept regression)"
        )
        return False, lines
    lines.append("PASS  ml_dsa_65_verify rejects a tampered message")

    # A wrong-length key is a bug in the clean-room decoder that fed it, not
    # a signature rejection, so it must not be reported as `False` (#550).
    try:
        ml_dsa_65_verify(pk[:-1], sig, message)
    except RuntimeError:
        lines.append("PASS  ml_dsa_65_verify raises on a wrong-length public key")
    else:
        lines.append(
            "FAIL  ml_dsa_65_verify reported a wrong-length public key as a "
            "verify result instead of raising (decoder bug masked as rejection)"
        )
        return False, lines

    return True, lines


# ---------------------------------------------------------------------------
# Section 3b: ed25519_verify helper — direct tamper-rejection regression
# ---------------------------------------------------------------------------
#
# `ed25519_verify` maps "no exception from `Ed25519PublicKey.verify`" to
# True. If a future `cryptography` major made `verify` RETURN a bool instead
# of raising, the helper would return True unconditionally -- Section 3's
# bug inverted into a silent ACCEPT. Section 2's tamper cases do not cover
# it: they reach the Ed25519 check, but the ML-DSA half of `hybrid_verify`
# and the AEAD still reject the file, masking a silent Ed25519 accept (#550).


def section3b_ed25519_verify_regression() -> tuple[bool, list[str]]:
    """Direct round-trip + tamper checks against `ed25519_verify`.

    Same contract as Section 3: True on a clean sig, False on a flipped
    signature, False on a flipped message. Fresh keypair per run.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PublicFormat,
    )

    lines: list[str] = []
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    message = b"secretary-conformance ed25519 verify regression"
    sig = sk.sign(message)

    if not ed25519_verify(pk, sig, message):
        lines.append("FAIL  ed25519_verify rejected a valid signature")
        return False, lines
    lines.append("PASS  ed25519_verify accepts a valid signature")

    if ed25519_verify(pk, _bytes_flip(sig, len(sig) // 2), message):
        lines.append(
            "FAIL  ed25519_verify accepted a tampered signature "
            "(silent-accept regression)"
        )
        return False, lines
    lines.append("PASS  ed25519_verify rejects a tampered signature")

    if ed25519_verify(pk, sig, _bytes_flip(message, 0)):
        lines.append(
            "FAIL  ed25519_verify accepted a tampered message "
            "(silent-accept regression)"
        )
        return False, lines
    lines.append("PASS  ed25519_verify rejects a tampered message")

    try:
        ed25519_verify(pk[:-1], sig, message)
    except RuntimeError:
        lines.append("PASS  ed25519_verify raises on a wrong-length public key")
    else:
        lines.append(
            "FAIL  ed25519_verify reported a wrong-length public key as a "
            "verify result instead of raising (decoder bug masked as rejection)"
        )
        return False, lines

    return True, lines
