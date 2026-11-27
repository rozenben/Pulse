//! BAV key material from the file-based software keystore (KMS stand-in,
//! docs/DEVIATIONS.md §1): `.dev/keys/bav-receipt.key`, `bav-vtoken.key`
//! and one shared caller key per allow-listed caller,
//! `bav-caller-<name>.hex`. Private files must be mode 0600.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use p256::ecdsa::{SigningKey, VerifyingKey};
use p256::pkcs8::DecodePrivateKey;
use rand_core::{OsRng, RngCore};

/// Receipt key name.
pub const RECEIPT_KEY: &str = "bav-receipt";
/// Verification-token key name.
pub const VTOKEN_KEY: &str = "bav-vtoken";
/// Caller key file prefix.
pub const CALLER_PREFIX: &str = "bav-caller-";

/// Loaded keys.
#[derive(Clone)]
pub struct Keys {
    pub receipt: SigningKey,
    pub vtoken: SigningKey,
    /// caller name -> shared HMAC key (>= 32 bytes).
    pub callers: HashMap<String, Vec<u8>>,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material.
        f.debug_struct("Keys")
            .field("callers", &self.callers.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

fn read_private(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!("{} must be mode 0600", path.display()));
    }
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn load_p256(dir: &Path, name: &str) -> Result<SigningKey, String> {
    let pem = read_private(&dir.join(format!("{name}.key")))?;
    SigningKey::from_pkcs8_pem(&pem).map_err(|e| format!("{name}: not a P-256 PKCS#8 key: {e}"))
}

impl Keys {
    /// Load from a keystore directory (must not be group/world accessible).
    pub fn load(dir: &Path) -> Result<Keys, String> {
        let meta = fs::metadata(dir)
            .map_err(|e| format!("{}: {e} (run scripts/gen-dev-keys.sh)", dir.display()))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!("{} must be mode 0700", dir.display()));
        }
        let mut callers = HashMap::new();
        for ent in fs::read_dir(dir).map_err(|e| e.to_string())? {
            let ent = ent.map_err(|e| e.to_string())?;
            let fname = ent.file_name().to_string_lossy().to_string();
            if let Some(name) = fname
                .strip_prefix(CALLER_PREFIX)
                .and_then(|r| r.strip_suffix(".hex"))
            {
                let hexs = read_private(&ent.path())?;
                let key = hex::decode(hexs.trim()).map_err(|_| format!("{fname}: not hex"))?;
                if key.len() < 32 {
                    return Err(format!("{fname}: caller key must be >= 32 bytes"));
                }
                callers.insert(name.to_string(), key);
            }
        }
        Ok(Keys {
            receipt: load_p256(dir, RECEIPT_KEY)?,
            vtoken: load_p256(dir, VTOKEN_KEY)?,
            callers,
        })
    }

    /// Fresh random keys (unit tests).
    pub fn generate(callers: &[&str]) -> Keys {
        let mut map = HashMap::new();
        for c in callers {
            let mut k = vec![0u8; 32];
            OsRng.fill_bytes(&mut k);
            map.insert((*c).to_string(), k);
        }
        Keys {
            receipt: SigningKey::random(&mut OsRng),
            vtoken: SigningKey::random(&mut OsRng),
            callers: map,
        }
    }

    pub fn receipt_public(&self) -> VerifyingKey {
        *self.receipt.verifying_key()
    }

    pub fn vtoken_public(&self) -> VerifyingKey {
        *self.vtoken.verifying_key()
    }
}
