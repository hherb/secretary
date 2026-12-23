//! Fast on-disk vault builder for C.4 convergence tests. Wraps the shared
//! `fast_vault` builder in a named type so later convergence tasks can
//! compose it without re-implementing the construction each time.

use std::path::{Path, PathBuf};

use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

use secretary_core::crypto::secret::SecretBytes;
use secretary_core::vault::{open_vault, Manifest, Unlocker};

// By path, so the four test binaries that pull in `convergence_helpers` need
// no `mod fast_vault;` of their own.
#[path = "../fast_vault/mod.rs"]
mod fast_vault;

pub const BASELINE_PASSWORD: &[u8] = b"c4-convergence-test-password";
pub const BASELINE_CREATED_AT_MS: u64 = fast_vault::CREATED_AT_MS;
const BASELINE_SEED: u8 = 0xC4;

pub struct Baseline {
    _tmp: tempfile::TempDir,
    folder: PathBuf,
    password: SecretBytes,
}

impl Baseline {
    pub fn create() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let folder = tmp.path().to_path_buf();
        let mut rng = ChaCha20Rng::from_seed([BASELINE_SEED; 32]);
        let password = SecretBytes::new(BASELINE_PASSWORD.to_vec());
        fast_vault::write_fast_vault(&folder, &mut rng, &password, "C4 Convergence");

        Self {
            _tmp: tmp,
            folder,
            password,
        }
    }

    /// Build a new baseline whose on-disk state is a deep copy of an
    /// already-edited device folder — used to seed a common-ancestor
    /// record both devices then edit. The password is unchanged.
    pub fn from_folder(src: &Path, password: SecretBytes) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let folder = tmp.path().to_path_buf();
        crate::convergence_helpers::copy_dir_recursive(src, &folder);
        Self {
            _tmp: tmp,
            folder,
            password,
        }
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }

    pub fn password(&self) -> &SecretBytes {
        &self.password
    }

    /// Opens the vault (a full cryptographic unlock via open_vault) and returns the decrypted
    /// manifest; the identity_block_key and other OpenVault fields are dropped (and zeroized)
    /// on return.
    pub fn open_manifest(&self) -> Manifest {
        let open = open_vault(&self.folder, Unlocker::Password(&self.password), None)
            .expect("open baseline");
        open.manifest
    }
}
