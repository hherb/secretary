//! Reading a block's own file and its conflict copies off disk, each
//! authenticated against the owner identity before it reaches a merge.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::{authenticate_block_envelope, enumerate_block_siblings, MAX_BLOCK_FILE_SIZE};
use crate::crypto::sig::{Ed25519Public, MlDsa65Public};
use crate::identity::fingerprint::Fingerprint;
use crate::sync::bundle::{BlockEnvelope, UnusableCause, UnusableFile};

/// `blocks/<uuid>.cbor.enc` under `folder`: the block's own file, beside which
/// a sync tool leaves its conflict copies.
pub(super) fn canonical_block_path(folder: &Path, block_uuid: &[u8; 16]) -> PathBuf {
    folder
        .join(crate::vault::orchestrators::BLOCKS_SUBDIR)
        .join(
            crate::vault::orchestrators::format_uuid_hyphenated(block_uuid)
                + crate::vault::orchestrators::BLOCK_FILE_EXTENSION,
        )
}

/// Every authenticated sibling of `block_uuid`'s block file, in path order
/// (see [`read_block_envelope`]). The first sibling that is unusable is
/// recorded in `unusable` unless the block already has an entry there.
/// Folder-level I/O errors propagate.
pub(super) fn read_sibling_envelopes(
    folder: &Path,
    block_uuid: &[u8; 16],
    canonical_owner_fp: Fingerprint,
    owner_ed25519_pk: &Ed25519Public,
    owner_ml_dsa_65_pk: &MlDsa65Public,
    unusable: &mut BTreeMap<[u8; 16], UnusableFile>,
) -> Result<Vec<BlockEnvelope>, std::io::Error> {
    Ok(enumerate_block_siblings(folder, block_uuid)?
        .into_iter()
        .filter_map(|path| {
            match read_block_envelope(
                path,
                canonical_owner_fp,
                owner_ed25519_pk,
                owner_ml_dsa_65_pk,
            ) {
                Ok(envelope) => Some(envelope),
                Err(file) => {
                    unusable.entry(*block_uuid).or_insert(file);
                    None
                }
            }
        })
        .collect())
}

/// Read one candidate block file and authenticate it against the owner
/// identity. The [`UnusableFile`], logged at debug level, when it is
/// unreadable, empty or over [`MAX_BLOCK_FILE_SIZE`], or fails authentication
/// (spec §1a-D3).
pub(super) fn read_block_envelope(
    path: PathBuf,
    canonical_owner_fp: Fingerprint,
    owner_ed25519_pk: &Ed25519Public,
    owner_ml_dsa_65_pk: &MlDsa65Public,
) -> Result<BlockEnvelope, UnusableFile> {
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(err) => {
            tracing::debug!(
                path = %path.display(),
                error = %err,
                "block file skipped: read error"
            );
            return Err(UnusableFile {
                path,
                cause: UnusableCause::Read(err.kind()),
            });
        }
    };
    if bytes.is_empty() || bytes.len() > MAX_BLOCK_FILE_SIZE {
        tracing::debug!(
            path = %path.display(),
            size = bytes.len(),
            "block file skipped: size out of bounds"
        );
        return Err(UnusableFile {
            path,
            cause: UnusableCause::SizeOutOfBounds,
        });
    }
    authenticate_block_envelope(
        &bytes,
        path.clone(),
        canonical_owner_fp,
        owner_ed25519_pk,
        owner_ml_dsa_65_pk,
    )
    .map_err(|cause| UnusableFile { path, cause })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(path: PathBuf) -> Result<BlockEnvelope, UnusableFile> {
        let pq = MlDsa65Public::from_bytes(&[0u8; 1952]).expect("pq pk length");
        read_block_envelope(path, [0u8; 16], &[0u8; 32], &pq)
    }

    /// Each way a file can be unusable is reported with its own path (#792).
    #[test]
    fn an_unusable_file_names_its_path_and_cause() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing = tmp.path().join("missing.cbor.enc");
        let empty = tmp.path().join("empty.cbor.enc");
        let garbage = tmp.path().join("garbage.cbor.enc");
        std::fs::write(&empty, b"").unwrap();
        std::fs::write(&garbage, b"not a block envelope").unwrap();
        for (path, cause) in [
            (missing, UnusableCause::Read(std::io::ErrorKind::NotFound)),
            (empty, UnusableCause::SizeOutOfBounds),
            (garbage, UnusableCause::Undecodable),
        ] {
            assert_eq!(
                read(path.clone()).unwrap_err(),
                UnusableFile { path, cause }
            );
        }
    }

    /// The first unusable sibling is kept, and an entry already recorded for
    /// the block (from a file read earlier) is not replaced.
    #[test]
    fn the_first_unusable_sibling_is_recorded_once() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let block = [0xAA; 16];
        let own = canonical_block_path(tmp.path(), &block);
        std::fs::create_dir(own.parent().unwrap()).unwrap();
        let first = own.with_extension("enc.a");
        std::fs::write(&first, b"").unwrap();
        std::fs::write(own.with_extension("enc.b"), b"junk").unwrap();
        let pq = MlDsa65Public::from_bytes(&[0u8; 1952]).expect("pq pk length");
        let mut unusable = BTreeMap::new();
        let got = read_sibling_envelopes(tmp.path(), &block, [0; 16], &[0; 32], &pq, &mut unusable)
            .expect("scan");
        assert!(got.is_empty());
        assert_eq!(
            unusable.get(&block),
            Some(&UnusableFile {
                path: first,
                cause: UnusableCause::SizeOutOfBounds
            })
        );

        let earlier = UnusableFile {
            path: own,
            cause: UnusableCause::WrongAuthor,
        };
        let mut unusable = BTreeMap::from([(block, earlier.clone())]);
        read_sibling_envelopes(tmp.path(), &block, [0; 16], &[0; 32], &pq, &mut unusable)
            .expect("scan");
        assert_eq!(unusable.get(&block), Some(&earlier));
    }
}
