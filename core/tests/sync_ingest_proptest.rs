//! Property tests for C.1.1a conflict-copy ingestion.
//!
//! Three properties:
//!   - `prop_ingest_idempotent`: calling `sync_once` twice with
//!     identical inputs yields equally-shaped outcomes (no hidden
//!     state mutation between invocations).
//!   - `prop_ingest_silently_rejects_junk`: arbitrary bytes written to
//!     a sibling-named `*.cbor.enc` file in the vault folder never
//!     authenticate (the resulting `bundle.copies` excludes the junk).
//!   - `prop_ingest_order_and_naming_independent` (#828): for 1..=4
//!     owner-signed siblings, some forged, exactly the genuine ones
//!     authenticate, whichever name each sibling carries and so in
//!     whatever order enumeration visits them; the same holds for the
//!     block divergence they carry (#956).

#![forbid(unsafe_code)]

mod fixtures;
mod sync_helpers;

use proptest::prelude::*;
use secretary_core::sync::{sync_once, SyncOutcome, SyncState, VaultBundle};
use secretary_core::unlock::open_with_password;
use secretary_core::vault::block::VectorClockEntry;
use sync_helpers::{
    block_file_path, fresh_vault_two_concurrent_manifests, fresh_vault_with_clock,
    golden_vault_001_first_block_uuid, write_forged_manifest_at_with, write_manifest_at_with,
    ManifestForgery, MANIFEST_FILENAME,
};

fn open_identity(folder: &std::path::Path) -> secretary_core::unlock::UnlockedIdentity {
    let password = fixtures::golden_vault_001_password();
    let vault_toml = std::fs::read(folder.join("vault.toml")).unwrap();
    let bundle = std::fs::read(folder.join("identity.bundle.enc")).unwrap();
    open_with_password(&vault_toml, &bundle, &password).unwrap()
}

use fixtures::extract_vault_uuid;

proptest! {
    // Cases reduced from the default 256 because each iteration runs
    // Argon2 + full sync_once + manifest re-signing. 16 cases × 2 calls
    // × ~few-seconds per invocation keeps the test under ~minute scope.
    #![proptest_config(ProptestConfig {
        cases: 16,
        .. ProptestConfig::default()
    })]

    /// Calling `sync_once` twice with identical inputs returns
    /// observationally-equal outcomes: same number of authenticated
    /// copies and the same diff-plan content.
    #[test]
    fn prop_ingest_idempotent(
        counter_a in 1u64..1000,
        counter_b in 1u64..1000,
    ) {
        let canonical_clock = vec![VectorClockEntry { device_uuid: [0xAA; 16], counter: counter_a }];
        let sibling_clock = vec![VectorClockEntry { device_uuid: [0xBB; 16], counter: counter_b }];
        let (folder, _tmp) = fresh_vault_two_concurrent_manifests(
            canonical_clock,
            "manifest.cbor.enc.proptest-sibling",
            sibling_clock,
        );
        let identity = open_identity(&folder);
        let state = SyncState::new(
            extract_vault_uuid(&folder),
            vec![VectorClockEntry { device_uuid: [0x77; 16], counter: 1 }],
        )
        .unwrap();

        let out1 = sync_once(&folder, &identity, &state, 0).unwrap();
        let out2 = sync_once(&folder, &identity, &state, 0).unwrap();

        match (&out1, &out2) {
            (
                SyncOutcome::ConcurrentDetected { bundle: b1, plan: p1, .. },
                SyncOutcome::ConcurrentDetected { bundle: b2, plan: p2, .. },
            ) => {
                prop_assert_eq!(b1.copies.len(), b2.copies.len(),
                    "idempotent count of authenticated copies");
                prop_assert_eq!(p1.diverging_blocks.clone(), p2.diverging_blocks.clone(),
                    "idempotent diff-plan");
            }
            (a, b) => prop_assert!(false, "expected ConcurrentDetected on both runs, got {a:?} / {b:?}"),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        .. ProptestConfig::default()
    })]

    /// For any arbitrary byte string written to a sibling-named
    /// `*.cbor.enc` file in the vault folder, `sync_once` never
    /// panics and never falsely accepts the junk into
    /// `bundle.copies`. Authentication is the security boundary; the
    /// filename is just the discovery hook.
    #[test]
    fn prop_ingest_silently_rejects_junk(
        garbage in proptest::collection::vec(any::<u8>(), 0..2048),
    ) {
        let canonical_clock = vec![VectorClockEntry { device_uuid: [0xAA; 16], counter: 1 }];
        let (folder, _tmp) = fresh_vault_with_clock(canonical_clock);
        std::fs::write(
            folder.join("manifest.cbor.enc.junk-fuzz"),
            &garbage,
        ).unwrap();

        let identity = open_identity(&folder);
        // state device 0x77 is unrelated to the canonical clock's
        // device 0xAA, so dispatch fires Concurrent and ingestion
        // runs.
        let state = SyncState::new(
            extract_vault_uuid(&folder),
            vec![VectorClockEntry { device_uuid: [0x77; 16], counter: 1 }],
        )
        .unwrap();

        let outcome = sync_once(&folder, &identity, &state, 0).unwrap();
        match outcome {
            SyncOutcome::ConcurrentDetected { bundle, .. } => {
                prop_assert!(
                    bundle.copies.is_empty(),
                    "junk bytes must never authenticate (got {} copies)",
                    bundle.copies.len()
                );
            }
            other => prop_assert!(false, "expected ConcurrentDetected, got {other:?}"),
        }
    }
}

/// One sibling of `prop_ingest_order_and_naming_independent`: forged
/// (`Some`, breaking exactly one authenticator MUST rule) or genuine
/// (`None`), plus the parts of the filename it is first written under.
#[derive(Debug, Clone)]
struct SiblingSpec {
    forgery: Option<bool>, // Some(true) = foreign vault_uuid, Some(false) = foreign author
    counter: u64,
    style: u8,
    tag: u16,
}

fn sibling_spec() -> impl Strategy<Value = SiblingSpec> {
    (
        prop_oneof![Just(None), Just(Some(true)), Just(Some(false))],
        1u64..1000,
        0u8..4,
        any::<u16>(),
    )
        .prop_map(|(forgery, counter, style, tag)| SiblingSpec {
            forgery,
            counter,
            style,
            tag,
        })
}

/// A sibling filename in one of the observed cloud-sync conventions;
/// `i` keeps the names of one case distinct.
fn sibling_name(style: u8, tag: u16, i: usize) -> String {
    match style {
        0 => format!("manifest.cbor.enc (conflicted copy {tag} {i})"), // Dropbox
        1 => format!("manifest.cbor.enc {i}{tag}"),                    // iCloud
        2 => format!("manifest.cbor.enc.sync-conflict-{tag}-{i}"),     // Syncthing
        _ => format!("manifest.cbor.enc.{tag}-{i}"),
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rng().fill_bytes(&mut b);
    b
}

/// `sync_once` on the Concurrent arm (state device 0x77 is in no fixture
/// clock), returning the ingested bundle.
fn concurrent_bundle(
    folder: &std::path::Path,
    identity: &secretary_core::unlock::UnlockedIdentity,
) -> VaultBundle {
    let state = SyncState::new(
        extract_vault_uuid(folder),
        vec![VectorClockEntry {
            device_uuid: [0x77; 16],
            counter: 1,
        }],
    )
    .unwrap();
    match sync_once(folder, identity, &state, 0).unwrap() {
        SyncOutcome::ConcurrentDetected { bundle, .. } => bundle,
        other => panic!("expected ConcurrentDetected, got {other:?}"),
    }
}

/// The authenticated copies' clocks, sorted: the bundle's copy multiset
/// with the enumeration order (`copies` follows path order) taken out.
fn copy_clocks(bundle: &VaultBundle) -> Vec<Vec<([u8; 16], u64)>> {
    let mut clocks: Vec<_> = bundle
        .copies
        .iter()
        .map(|c| {
            c.manifest
                .vector_clock
                .iter()
                .map(|e| (e.device_uuid, e.counter))
                .collect::<Vec<_>>()
        })
        .collect();
    clocks.sort();
    clocks
}

/// The diverging blocks' uuids, each with its count of authenticated
/// conflict-copy envelopes. Keys and counts only: `BlockEnvelope::source_path`
/// is absolute, so two vaults' envelopes never compare equal.
fn divergence_shape(bundle: &VaultBundle) -> Vec<([u8; 16], usize)> {
    bundle
        .diverging_blocks
        .iter()
        .map(|(uuid, d)| (*uuid, d.copy_envelopes.len()))
        .collect()
}

/// `blocks/<uuid>.cbor.enc` plus whatever a manifest sibling name adds to
/// `manifest.cbor.enc`: the block conflict copy the same sync tool would
/// leave beside it.
fn block_sibling_path(
    folder: &std::path::Path,
    block: &[u8; 16],
    manifest_name: &str,
) -> std::path::PathBuf {
    let suffix = manifest_name
        .strip_prefix(MANIFEST_FILENAME)
        .expect("sibling names extend the manifest filename");
    let canonical = block_file_path(folder, block);
    let name = canonical.file_name().unwrap().to_str().unwrap();
    canonical.with_file_name(format!("{name}{suffix}"))
}

proptest! {
    // Each case signs up to four siblings (one cheap-KDF open each) and
    // runs `sync_once` twice; 16 cases keeps it at the other properties'
    // scale.
    #![proptest_config(ProptestConfig {
        cases: 16,
        .. ProptestConfig::default()
    })]

    /// For 1..=4 owner-signed siblings, each genuine or forged, exactly the
    /// genuine ones authenticate, and that does not depend on naming: the
    /// same envelopes re-filed under rotated names (so with two or more,
    /// enumeration visits them in another order) ingest to the same copy
    /// multiset. Every sibling also gives the vault's first block a clock
    /// concurrent with canonical's, and each genuine one leaves a block
    /// conflict copy (#956): that block diverges iff some sibling is
    /// genuine, with one copy envelope per genuine sibling, in both vaults.
    #[test]
    fn prop_ingest_order_and_naming_independent(
        specs in proptest::collection::vec(sibling_spec(), 1..=4),
        rotation in any::<usize>(),
    ) {
        let canonical_clock = vec![VectorClockEntry { device_uuid: [0xAA; 16], counter: 1 }];
        let (folder_a, _tmp_a) = fresh_vault_with_clock(canonical_clock);
        let block = golden_vault_001_first_block_uuid(&folder_a);
        // Snapshot before any sibling exists: B differs from A only in
        // the sibling files copied into it below.
        let tmp_b = secretary_test_utils::copy_dir_to_tempdir(&folder_a);
        let folder_b = tmp_b.path();

        let names: Vec<String> = specs
            .iter()
            .enumerate()
            .map(|(i, s)| sibling_name(s.style, s.tag, i))
            .collect();
        let mut genuine = Vec::new();
        for (i, spec) in specs.iter().enumerate() {
            // Distinct device per sibling, so every clock is distinct.
            let clock = vec![VectorClockEntry {
                device_uuid: [0xB0 + i as u8; 16],
                counter: spec.counter,
            }];
            let nonce = random_bytes::<24>();
            // Concurrent with canonical's summary (another device), so the
            // block diverges if this sibling authenticates.
            let block_clock = clock.clone();
            let bump = move |m: &mut secretary_core::vault::Manifest| {
                m.blocks
                    .iter_mut()
                    .find(|b| b.block_uuid == block)
                    .expect("first block listed")
                    .vector_clock_summary = block_clock;
            };
            match spec.forgery {
                None => {
                    genuine.push(vec![(clock[0].device_uuid, clock[0].counter)]);
                    write_manifest_at_with(&folder_a, &names[i], clock, &nonce, bump);
                }
                Some(true) => write_forged_manifest_at_with(
                    &folder_a, &names[i], clock, &nonce,
                    ManifestForgery::VaultUuid(random_bytes::<16>()),
                    bump,
                ),
                Some(false) => write_forged_manifest_at_with(
                    &folder_a, &names[i], clock, &nonce,
                    ManifestForgery::AuthorFingerprint(random_bytes::<16>()),
                    bump,
                ),
            }
        }
        genuine.sort();

        // Each genuine sibling's block conflict copy: the owner-signed
        // canonical block bytes, which its manifest's unchanged fingerprint
        // binds. Written after the manifests, whose writer opens the vault.
        let canonical_block = std::fs::read(block_file_path(&folder_a, &block)).unwrap();
        for (spec, name) in specs.iter().zip(&names) {
            if spec.forgery.is_none() {
                std::fs::write(block_sibling_path(&folder_a, &block, name), &canonical_block)
                    .unwrap();
            }
        }

        // Sibling i takes the name sibling (i + shift) % n had in A. A
        // shift in 1..n moves every sibling once there are two or more.
        let n = specs.len();
        let shift = if n > 1 { 1 + rotation % (n - 1) } else { 0 };
        for i in 0..n {
            let j = (i + shift) % n;
            std::fs::copy(folder_a.join(&names[i]), folder_b.join(&names[j])).unwrap();
            if specs[i].forgery.is_none() {
                std::fs::copy(
                    block_sibling_path(&folder_a, &block, &names[i]),
                    block_sibling_path(folder_b, &block, &names[j]),
                )
                .unwrap();
            }
        }

        let identity = open_identity(&folder_a);
        let bundle_a = concurrent_bundle(&folder_a, &identity);
        let bundle_b = concurrent_bundle(folder_b, &identity);

        let divergence = if genuine.is_empty() {
            vec![]
        } else {
            vec![(block, genuine.len())]
        };
        prop_assert_eq!(copy_clocks(&bundle_a), genuine.clone(),
            "exactly the genuine siblings authenticate");
        prop_assert_eq!(copy_clocks(&bundle_b), genuine,
            "renaming the siblings changes which ones authenticate");
        prop_assert_eq!(divergence_shape(&bundle_a), divergence.clone(),
            "the block diverges iff a genuine sibling authenticates");
        prop_assert_eq!(divergence_shape(&bundle_b), divergence,
            "renaming the siblings changes the block divergence");
    }
}
