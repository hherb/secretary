use super::{SecretBytes, SecretString};

// --- SecretString -------------------------------------------------------

#[test]
fn secret_string_round_trips_via_from_str() {
    let s: SecretString = "alice".into();
    assert_eq!(s.expose(), "alice");
    assert_eq!(s.len(), 5);
    assert!(!s.is_empty());
}

#[test]
fn secret_string_round_trips_via_from_string() {
    let s: SecretString = String::from("hunter2").into();
    assert_eq!(s.expose(), "hunter2");
}

#[test]
fn secret_string_empty_is_empty() {
    let s: SecretString = "".into();
    assert!(s.is_empty());
    assert_eq!(s.len(), 0);
}

#[test]
fn secret_string_debug_redacts_content() {
    let s: SecretString = "very-secret-password".into();
    let rendered = format!("{:?}", s);
    assert!(
        !rendered.contains("very-secret-password"),
        "Debug output leaked plaintext: {rendered}"
    );
    assert!(
        rendered.contains("len"),
        "Debug output should include len: {rendered}"
    );
}

#[test]
fn secret_string_eq_equal_inputs() {
    let a: SecretString = "password".into();
    let b: SecretString = "password".into();
    assert_eq!(a, b);
}

#[test]
fn secret_string_eq_unequal_same_length() {
    let a: SecretString = "passwordA".into();
    let b: SecretString = "passwordB".into();
    assert_ne!(a, b);
}

#[test]
fn secret_string_eq_unequal_different_lengths() {
    let a: SecretString = "short".into();
    let b: SecretString = "much-longer-string".into();
    assert_ne!(a, b);
}

#[test]
fn secret_string_clone_is_independent() {
    let original: SecretString = "shared-secret".into();
    let cloned = original.clone();
    assert_eq!(original, cloned);
    // Clone returns the same logical value but a distinct heap allocation.
    assert!(!core::ptr::eq(
        original.expose().as_ptr(),
        cloned.expose().as_ptr()
    ));
    // Dropping the original leaves the clone valid.
    drop(original);
    assert_eq!(cloned.expose(), "shared-secret");
}

// --- SecretBytes (sister coverage; previously untested) -----------------

#[test]
fn secret_bytes_round_trips_via_from_vec() {
    let b: SecretBytes = vec![0xde, 0xad, 0xbe, 0xef].into();
    assert_eq!(b.expose(), &[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(b.len(), 4);
    assert!(!b.is_empty());
}

#[test]
fn secret_bytes_round_trips_via_from_slice() {
    let b: SecretBytes = (&[0x11u8, 0x22, 0x33][..]).into();
    assert_eq!(b.expose(), &[0x11, 0x22, 0x33]);
}

#[test]
fn secret_bytes_debug_redacts_content() {
    let b: SecretBytes = vec![0xca, 0xfe, 0xba, 0xbe].into();
    let rendered = format!("{:?}", b);
    assert!(!rendered.contains("ca"), "Debug leaked hex: {rendered}");
    assert!(!rendered.contains("0xca"), "Debug leaked hex: {rendered}");
    assert!(
        rendered.contains("len"),
        "Debug should include len: {rendered}"
    );
}

#[test]
fn secret_bytes_eq_unequal_different_lengths() {
    let a: SecretBytes = vec![0x00; 4].into();
    let b: SecretBytes = vec![0x00; 8].into();
    assert_ne!(a, b);
}

#[test]
fn secret_bytes_clone_is_independent() {
    let original: SecretBytes = vec![1, 2, 3, 4].into();
    let cloned = original.clone();
    assert_eq!(original, cloned);
    assert!(!core::ptr::eq(
        original.expose().as_ptr(),
        cloned.expose().as_ptr()
    ));
    drop(original);
    assert_eq!(cloned.expose(), &[1, 2, 3, 4]);
}

// --- SecretBytes::concat (#524) ------------------------------------------

#[test]
fn concat_joins_parts_in_order() {
    let s = SecretBytes::concat(&[b"abc", b"de", b"f"]);
    assert_eq!(s.expose(), b"abcdef");
}

#[test]
fn concat_length_is_the_sum_of_part_lengths() {
    // The property the realloc argument rests on: the buffer ends up
    // holding exactly what was reserved for it. A shorter or longer
    // result would mean capacity and pushes had drifted apart, which is
    // the drift `concat` exists to make unrepresentable (#524).
    let parts: [&[u8]; 4] = [&[0u8; 32], &[1u8; 32], &[2u8; 1088], &[3u8; 7]];
    let expected: usize = parts.iter().map(|p| p.len()).sum();
    let s = SecretBytes::concat(&parts);
    assert_eq!(s.len(), expected);
}

#[test]
fn concat_reserves_exactly_the_total_length() {
    // The no-reallocation property, asserted rather than argued.
    //
    // `Vec::with_capacity(n)` may over-allocate in principle, but the
    // global allocator does not for these sizes, so `capacity == total`
    // is the observable signature of "reserved once, never grew". If a
    // future edit lets the reservation and the pushes drift, this reads
    // the grown capacity — measured against a deliberately-short
    // reservation over the same parts: capacity 2304, total 1159.
    //
    // Four parts, sized after `derive_wrap_key`'s `ikm` components — two
    // 32-byte shared secrets and an ML-KEM-768-sized 1088-byte
    // ciphertext, which is the part large enough to force a growth if the
    // reservation were ever short. Not the full six-slice `ikm`: this
    // asserts the constructor's arithmetic, not that call site's shape.
    let parts: [&[u8]; 4] = [&[0u8; 32], &[1u8; 32], &[2u8; 1088], &[3u8; 7]];
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let s = SecretBytes::concat(&parts);
    assert_eq!(
        s.inner.capacity(),
        total,
        "concat reallocated: a growing push frees the old buffer unwiped"
    );
}

#[test]
fn concat_skips_empty_parts_without_disturbing_order() {
    let s = SecretBytes::concat(&[b"", b"xy", b"", b"z", b""]);
    assert_eq!(s.expose(), b"xyz");
}

#[test]
fn concat_of_no_parts_is_empty() {
    let s = SecretBytes::concat(&[]);
    assert!(s.is_empty());
    assert_eq!(s.len(), 0);
}

#[test]
fn concat_of_a_single_part_copies_it() {
    let s = SecretBytes::concat(&[b"only"]);
    assert_eq!(s.expose(), b"only");
}

// --- SecretBytes::try_build (#588) ---------------------------------------

#[test]
fn try_build_returns_what_the_fill_wrote_in_the_given_allocation() {
    let s = SecretBytes::try_build(Vec::with_capacity(64), |buf| {
        buf.extend_from_slice(&[7u8; 64]);
        Ok::<(), ()>(())
    })
    .expect("fill succeeded");
    assert_eq!(s.expose(), &[7u8; 64]);
    // The caller's reservation is the buffer that ends up wrapped — not a
    // copy — which is what lets `to_canonical_vec` pre-reserve through it.
    assert_eq!(s.inner.capacity(), 64);
}

#[test]
fn try_build_propagates_the_fill_error() {
    let r = SecretBytes::try_build(Vec::new(), |buf| {
        buf.extend_from_slice(b"partial");
        Err("fill failed")
    });
    assert_eq!(r.err(), Some("fill failed"));
}
