//! Generator (run manually; writes the fixture + the differential-replay
//! seed corpus).

use std::path::PathBuf;

use secretary_core::vault::manifest::{decode_manifest, encode_manifest};

use super::build::{base_manifest, encode_case};
use super::cases::{Verdict, CASES};

/// Regenerates `core/tests/data/manifest_uniqueness_kat.json` and this
/// corpus's six `core/fuzz/seeds/manifest_body/` seeds.
///
/// Run manually only:
///
///     cargo test --release --workspace -- --ignored generate_manifest_uniqueness_kat --nocapture
///
/// **This generator asserts the specification; it does not launder
/// it.** For every case it compares `decode_manifest`'s ACTUAL verdict
/// against `Case::verdict` and panics on a mismatch instead of
/// recording whatever the decoder happened to do. A generator that
/// wrote down the observed verdict would make
/// `manifest_uniqueness_kat_replays` vacuous — it would pass no matter
/// how the decoder's behaviour changed, because the fixture would
/// always describe the current behaviour rather than the required one.
/// If this panics, the fix is either the decoder (a real regression) or
/// the `CASES` table (a deliberate, reviewed change to
/// `docs/vault-format.md` §4.2) — never silently absorbing the new
/// value by regenerating.
///
/// The seeds share `core/fuzz/seeds/manifest_body/` with the sibling
/// corpus. Neither generator clears that directory and the label
/// namespaces are disjoint, so the two coexist; `differential_replay.rs`
/// picks these six up as a third replay path with no wiring change (its
/// per-target floor is `Target::min_corpus_inputs`, which counts them).
#[test]
#[ignore]
fn generate_manifest_uniqueness_kat() {
    let seeds_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/manifest_body");
    std::fs::create_dir_all(&seeds_dir)
        .unwrap_or_else(|e| panic!("create {}: {e}", seeds_dir.display()));

    // Everything is computed and asserted BEFORE anything is written.
    // Writing inside the loop left cases 0..N-1's seeds updated on disk
    // while the fixture JSON still described the old corpus whenever a
    // later case tripped an assertion below -- a half-applied
    // regeneration from a generator whose whole doc is about not
    // absorbing changes silently (#599 review). Detectable via
    // `git status`, since the seeds are tracked, but a generator should
    // not need that.
    let mut rows = Vec::new();
    let mut seeds: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    for case in CASES {
        let body = encode_case(case);

        let outcome = decode_manifest(&body);
        let got_accept = outcome.is_ok();
        assert_eq!(
            got_accept,
            case.verdict.accepts(),
            "GENERATOR MUST NOT LAUNDER THE SPEC: case={} table says \
             expect_accept={}, decoder actually returned accept={}. This is \
             either a decoder regression or a deliberate, reviewed change to \
             vault-format.md §4.2's repeated-value rules -- it must not be \
             silently absorbed by regenerating the fixture.",
            case.label,
            case.verdict.accepts(),
            got_accept
        );
        // Same stance one level finer: the VARIANT is part of the
        // specification this table records, so a row that starts being
        // rejected by some other check is a mismatch to resolve, not a
        // detail to regenerate over.
        if let (Verdict::Reject { decode, .. }, Err(e)) = (&case.verdict, &outcome) {
            assert!(
                decode(e),
                "GENERATOR MUST NOT LAUNDER THE SPEC: case={} was rejected by a \
                 DIFFERENT check than the §4.2 repeated-value rule it is named \
                 for ({e:?}).",
                case.label
            );
        }

        // The writer half, asserted in the generator for the same
        // reason as the reader half: a fixture must not be minted
        // from a tree whose encoder disagrees with the table.
        let mut mutated = base_manifest();
        (case.mutate)(&mut mutated);
        let encoded = encode_manifest(&mutated);
        assert_eq!(
            encoded.is_ok(),
            case.verdict.accepts(),
            "GENERATOR MUST NOT LAUNDER THE SPEC: case={} table says \
             expect_accept={}, encode_manifest actually returned accept={}. \
             §4.2 binds writers as well as readers.",
            case.label,
            case.verdict.accepts(),
            encoded.is_ok()
        );
        if let (Verdict::Reject { encode, .. }, Err(e)) = (&case.verdict, &encoded) {
            assert!(
                encode(e),
                "GENERATOR MUST NOT LAUNDER THE SPEC: case={} was refused by the \
                 encoder for a DIFFERENT reason than the §4.2 repeated-value rule \
                 it is named for ({e:?}).",
                case.label
            );
        }

        rows.push(serde_json::json!({
            "label": case.label,
            "manifest_body_hex": hex::encode(&body),
            "expect_accept": case.verdict.accepts(),
        }));
        seeds.push((seeds_dir.join(format!("uniq__{}.bin", case.label)), body));
    }

    assert_eq!(rows.len(), CASES.len(), "one row per case");

    let doc = serde_json::json!({ "rows": rows });
    let json = serde_json::to_string_pretty(&doc).expect("serialize fixture");
    std::fs::write(super::fixture_path(), json).expect("write fixture");
    for (path, body) in &seeds {
        std::fs::write(path, body).unwrap_or_else(|e| panic!("write seed {}: {e}", path.display()));
    }

    // Sweep orphans, so the seed set is a FUNCTION of `CASES` rather
    // than the union of every label the table has ever had. Renaming a
    // case otherwise leaves `uniq__<old>.bin` behind, and
    // `differential_replay.rs` keeps replaying it forever against a row
    // that no longer exists (#599 review).
    //
    // Scoped to this corpus's `uniq__` prefix: the directory is SHARED
    // with other generators' seeds (`manifest_canonicality_kat`'s
    // `top__`/`block__`/`trash__`/`arraysort__`/`keyorder__` among them),
    // and deleting those here would silently shrink a corpus this
    // generator does not own.
    let keep: std::collections::BTreeSet<&std::path::Path> =
        seeds.iter().map(|(p, _)| p.as_path()).collect();
    for entry in std::fs::read_dir(&seeds_dir).expect("read seeds dir") {
        let path = entry.expect("dir entry").path();
        let is_ours = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("uniq__") && n.ends_with(".bin"));
        if is_ours && !keep.contains(path.as_path()) {
            std::fs::remove_file(&path)
                .unwrap_or_else(|e| panic!("remove orphan seed {}: {e}", path.display()));
            println!("removed orphan seed {}", path.display());
        }
    }
}
