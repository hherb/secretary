//! Secret-bearing wrappers with zeroize-on-drop and constant-time equality.
//!
//! The point of these types is to make every read of secret material visible
//! at use sites — hence [`SecretBytes::expose`] rather than `as_slice` or a
//! `Deref<Target=[u8]>` impl. Equality is constant-time so two secrets with
//! identical lengths cannot be distinguished by timing.
//!
//! `secrecy` was considered but skipped: its `expose_secret()` API is
//! reasonable, but rolling these thin wrappers ourselves keeps the public
//! surface small (one method name to grep for) and avoids tracking another
//! dependency's API stability.

use core::fmt;
use subtle::ConstantTimeEq;
pub use zeroize::{Zeroize, ZeroizeOnDrop};

/// Heap-allocated secret byte buffer. Zeroizes on drop and exposes contents
/// only through the explicit [`expose`](Self::expose) accessor.
///
/// `Clone` is derived to support record-content duplication during conflict
/// resolution (see [`vault::conflict`](crate::vault::conflict)) and proptest
/// shrinking; the resulting allocation is itself zeroize-on-drop. Callers
/// that only need to *read* the bytes should still prefer `.expose()`.
#[derive(Zeroize, ZeroizeOnDrop, Clone)]
pub struct SecretBytes {
    inner: Vec<u8>,
}

impl SecretBytes {
    /// Take ownership of `bytes`. The original `Vec<u8>` is moved in; its
    /// allocation is zeroized when the resulting `SecretBytes` is dropped.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { inner: bytes }
    }

    /// Build a secret by concatenating `parts`, reserving capacity for
    /// exactly their total length.
    ///
    /// Prefer this over `let mut v = Vec::with_capacity(n); v.extend_from_slice(..);
    /// let s = SecretBytes::new(v);` for any incrementally-built secret. That
    /// shape has two failure modes this constructor removes:
    ///
    /// 1. The buffer is not wrapper-covered until the final statement, so an
    ///    unwinding panic part-way through the fill frees it unwiped. Here the
    ///    wrapper exists before the first push (#513's wrap-before-use rule).
    /// 2. More subtly, if the hand-written capacity is ever wrong, an
    ///    `extend_from_slice` REALLOCATES: the allocator copies to a new block
    ///    and frees the old one, unwiped. Wrapping first does not help —
    ///    `Drop` wipes whatever buffer the `Vec` points at when it drops, which
    ///    is the new one. Here the capacity and the pushes are derived from the
    ///    same `parts` slice in the same function, so they cannot drift and no
    ///    reallocation can occur (#524).
    ///
    /// That second property is structural rather than dynamically enforced —
    /// but it IS observable, and `concat_reserves_exactly_the_total_length`
    /// pins it. An earlier version of this comment said "a reallocation that
    /// did not happen is not observable from safe Rust, so there is no test
    /// for it": `Vec::capacity()` is safe and public, and a drifted capacity
    /// shows up there immediately (measured: a deliberately short reservation
    /// over the same pushes ends at capacity 2304 against a total of 1159).
    ///
    /// The `usize` sum is `checked_add`ed rather than left to wrap. In release
    /// builds `overflow-checks` is off, so a plain `.sum()` would wrap
    /// silently, under-reserve, and reallocate — reintroducing failure mode 2
    /// above. It takes two live slices of ~2^63 bytes to get there, so this is
    /// a belt-and-braces `expect` on an unconstructible input, not a live path.
    #[must_use]
    pub fn concat(parts: &[&[u8]]) -> Self {
        let total: usize = parts
            .iter()
            .try_fold(0usize, |acc, p| acc.checked_add(p.len()))
            .expect("SecretBytes::concat: total length overflowed usize");
        // Wrapper first: `s` is `ZeroizeOnDrop` before any secret byte lands
        // in it, so an unwinding panic below drops and wipes it.
        let mut s = Self {
            inner: Vec::with_capacity(total),
        };
        for part in parts {
            s.inner.extend_from_slice(part);
        }
        s
    }

    /// Wrap `init` first, then fill it through `f` — the `SecretBytes`
    /// sibling of [`Sensitive::try_build`], for a buffer a fallible writer
    /// fills (#588). On `Err` the wrapper is dropped, and wiped, before the
    /// error propagates, so a fully written buffer cannot leave on an error
    /// path as a plain `Vec<u8>`.
    ///
    /// Wrapping first does not stop a REALLOCATION inside `f` from freeing
    /// the old block unwiped (see [`SecretBytes::concat`]); pass a `Vec`
    /// already reserved to the fill's bound.
    pub fn try_build<E>(
        init: Vec<u8>,
        f: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut s = Self { inner: init };
        f(&mut s.inner)?;
        Ok(s)
    }

    /// The backing allocation's capacity, for tests pinning that a
    /// pre-reserved buffer was never grown (reallocated).
    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Borrow the secret bytes. Use sites should be visible in code review:
    /// any line containing `.expose()` is reading secret material.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.inner
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl From<&[u8]> for SecretBytes {
    fn from(bytes: &[u8]) -> Self {
        Self::new(bytes.to_vec())
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBytes")
            .field("len", &self.inner.len())
            .finish()
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        // `ct_eq` short-circuits on length mismatch (returns 0/false) without
        // reading mismatched bytes; for equal lengths it's branch-free over
        // the byte content.
        self.inner.ct_eq(&other.inner).into()
    }
}

impl Eq for SecretBytes {}

/// Heap-allocated secret UTF-8 string. Zeroizes on drop and exposes contents
/// only through the explicit [`expose`](Self::expose) accessor.
///
/// Used for record field values that hold human-readable secrets (passwords,
/// secret notes, recovery phrases stored in records). Equality is constant-
/// time via the byte representation. Same `Clone` carve-out as
/// [`SecretBytes`].
#[derive(Zeroize, ZeroizeOnDrop, Clone)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// Take ownership of `s`. The original `String` is moved in; its
    /// allocation is zeroized when the resulting `SecretString` is dropped.
    #[must_use]
    pub fn new(s: String) -> Self {
        Self { inner: s }
    }

    /// Borrow the secret string. Use sites should be visible in code review:
    /// any line containing `.expose()` is reading secret material.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.inner
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl From<&str> for SecretString {
    fn from(s: &str) -> Self {
        Self::new(s.to_owned())
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretString")
            .field("len", &self.inner.len())
            .finish()
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.inner.as_bytes().ct_eq(other.inner.as_bytes()).into()
    }
}

impl Eq for SecretString {}

/// Generic secret wrapper for any `T: Zeroize`. Useful for fixed-size keys
/// like `[u8; 32]` where heap allocation would be wasteful.
///
/// Intentionally does **not** implement `PartialEq`. `subtle` only provides
/// `ConstantTimeEq` for slices and integer primitives; an `==` impl bounded on
/// `T: ConstantTimeEq` would silently fail to apply to `[u8; N]`, the
/// canonical use case. Callers that need constant-time equality on a fixed
/// array should compare slices explicitly:
///
/// ```ignore
/// use subtle::ConstantTimeEq;
/// let equal: bool = a.expose()[..].ct_eq(&b.expose()[..]).into();
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Sensitive<T: Zeroize> {
    inner: T,
}

impl<T: Zeroize> Sensitive<T> {
    #[must_use]
    pub fn new(value: T) -> Self {
        Self { inner: value }
    }

    /// Borrow the wrapped secret. Same review-visibility intent as
    /// [`SecretBytes::expose`].
    #[must_use]
    pub fn expose(&self) -> &T {
        &self.inner
    }

    /// Build a secret by filling a zeroed slot **in place**.
    ///
    /// The wrapper is constructed *before* `f` runs, so the value is live —
    /// and therefore `ZeroizeOnDrop`-covered — for the whole fill. An
    /// unwinding panic inside `f` drops it and wipes.
    ///
    /// Prefer this over `let mut buf = …; fill(&mut buf); let s =
    /// Sensitive::new(buf); buf.zeroize();`, where the trailing wipe is a
    /// separate statement that a panic can skip (#513).
    ///
    /// # Security
    ///
    /// `f` receives `&mut T`. A closure that moves the secret out — e.g. via
    /// `std::mem::swap` or `std::mem::replace` — defeats the wipe, because
    /// the wrapper would then zeroize whatever was swapped in. This borrow is
    /// deliberately scoped to one expression at the call site rather than
    /// exposed as a method on the type; every closure written here is a
    /// review point. See the design spec §2.2.
    ///
    /// The borrow itself cannot outlive the call — its lifetime is
    /// higher-ranked, so stashing `slot` in an outer variable is `E0521`,
    /// which is the property this constructor buys over a hypothetical
    /// `expose_mut()`. Only the move-out family above evades it.
    ///
    /// ```compile_fail
    /// # use secretary_core::crypto::secret::Sensitive;
    /// // E0521: borrowed data escapes outside of closure.
    /// let mut escaped: Option<&mut [u8; 32]> = None;
    /// let _s = Sensitive::build([0u8; 32], |slot| escaped = Some(slot));
    /// ```
    ///
    /// The companion below is identical except that it does not let the
    /// borrow escape, and it compiles. Keep the pair together: a
    /// `compile_fail` block passes when the code fails to build for *any*
    /// reason, so on its own it would still "pass" if the import path or the
    /// signature drifted, proving nothing.
    ///
    /// ```
    /// # use secretary_core::crypto::secret::Sensitive;
    /// let mut seen = 0usize;
    /// let s = Sensitive::build([0u8; 32], |slot| { seen = slot.len(); slot[0] = 1; });
    /// assert_eq!(seen, 32);
    /// assert_eq!(s.expose()[0], 1);
    /// ```
    ///
    /// Separately: because `f` returns `()`, a fill that silently does
    /// nothing (`hk.expand(tag, out).ok();`, `let _ = …`) yields a
    /// **fully-zero secret**, and `build` cannot detect it. Use
    /// [`Sensitive::try_build`] for anything fallible so the failure
    /// propagates instead of being wrapped.
    #[must_use]
    pub fn build(init: T, f: impl FnOnce(&mut T)) -> Self {
        let mut s = Self { inner: init };
        f(&mut s.inner);
        s
    }

    /// Fallible sibling of [`Sensitive::build`], for fills that can fail.
    ///
    /// On `Err`, the partially-filled wrapper is dropped — and wiped — before
    /// the error propagates, so an early `?` leaves no residue. Carries the
    /// same `&mut` caveat as [`Sensitive::build`].
    pub fn try_build<E>(init: T, f: impl FnOnce(&mut T) -> Result<(), E>) -> Result<Self, E> {
        let mut s = Self { inner: init };
        f(&mut s.inner)?;
        Ok(s)
    }
}

impl<T: Zeroize> fmt::Debug for Sensitive<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sensitive")
            .field("inner", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests;
