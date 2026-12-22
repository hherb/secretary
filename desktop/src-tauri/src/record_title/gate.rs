use secretary_core::crypto::secret::SecretString;
use secretary_ffi_bridge::FieldHandle;

/// Proof that `handle`'s name is in TITLE_NAMES, bound to that handle.
///
/// Private fields and no `Clone`: mintable only by [`Self::classify`],
/// spent by [`Self::expose`]. It borrows the handle it classified, so the
/// proof cannot be presented for a different field.
pub(crate) struct TitleField<'a> {
    rank: usize,
    name: String,
    handle: &'a FieldHandle,
}

impl<'a> TitleField<'a> {
    /// The allowlist gate. `None` for any name absent from TITLE_NAMES.
    /// Reads only the field's NAME, never its value.
    pub(crate) fn classify(handle: &'a FieldHandle) -> Option<Self> {
        let name = handle.name();
        super::allowlist_rank(&name).map(|rank| TitleField { rank, name, handle })
    }

    /// The binary-field gate, then the module's only `expose_text` call.
    /// Consumes the proof. `None` for a non-text field or a wiped handle.
    pub(crate) fn expose(self) -> Option<Candidate> {
        if !self.handle.is_text() {
            return None;
        }
        // Wrapped at the point of production, so the value is
        // `ZeroizeOnDrop`-covered for its whole life in the candidate
        // list, losers and truncated tails included (#527).
        // `SecretString::new` MOVES the String, so this adds no copy.
        let value = SecretString::new(self.handle.expose_text()?);
        Some(Candidate {
            rank: self.rank,
            name: self.name,
            value,
        })
    }
}

/// One allowlisted text field that cleared the gate, with its priority.
///
/// A named struct rather than the `(usize, String, String)` this used to
/// be: the two `String`s are adjacent and same-typed, so `push((rank,
/// value, name))` compiled cleanly and silently swapped the label with the
/// field name (#526 review). Its fields are private and its only
/// production constructor is [`TitleField::expose`] (#534).
pub(crate) struct Candidate {
    rank: usize,
    name: String,
    /// The field's decrypted plaintext, zeroize-on-drop.
    ///
    /// Not a bare `String`: the candidate list holds more than what
    /// ships. Priority-race losers never reach the frontend at all, and
    /// for a value longer than [`super::MAX_LABEL_CHARS`] only the
    /// truncated head does — so the tail is residue with no wire
    /// destination. `reveal.rs` beside this was hardened under #513's
    /// memory-hygiene pass and this code was not (#527).
    value: SecretString,
}

impl Candidate {
    pub(crate) fn rank(&self) -> usize {
        self.rank
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn value(&self) -> &SecretString {
        &self.value
    }

    /// Test-only constructor for `select_labels`' unit tests, which
    /// cannot build a `FieldHandle`. The rank still comes from
    /// `allowlist_rank`, so a test cannot invent a rank or rank a name
    /// the gate would refuse.
    #[cfg(test)]
    pub(crate) fn for_test(name: &str, value: &str) -> Self {
        Candidate {
            rank: super::allowlist_rank(name).expect("test name must be allowlisted"),
            name: name.to_owned(),
            value: SecretString::new(value.to_owned()),
        }
    }
}
