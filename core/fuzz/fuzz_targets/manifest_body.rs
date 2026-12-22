#![no_main]
use libfuzzer_sys::fuzz_target;
use secretary_core::vault::manifest;

fuzz_target!(|data: &[u8]| {
    // External roundtrip oracle over the decrypted manifest BODY (§4.2), the
    // CBOR payload `manifest_file` never reaches because it sits inside
    // aead_ct there. decode_manifest already re-encodes and compares
    // internally (§4.3 step 4, #572); this external check is
    // defense-in-depth — if that internal gate is ever weakened, this target
    // catches the regression. Its corpus also feeds `differential_replay.rs`,
    // which reads `corpus/manifest_body/` (#596).
    if let Ok(parsed) = manifest::decode_manifest(data) {
        // `encode_manifest` returns `SecretBytes` (#558, #565); `.expose()`
        // reads through it for the comparison.
        let reencoded = manifest::encode_manifest(&parsed)
            .expect("encode after successful decode must not fail");
        assert_eq!(
            reencoded.expose(),
            data,
            "manifest_body decode→encode roundtrip mismatch"
        );
    }
});
