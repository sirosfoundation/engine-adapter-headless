// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The headless holder's sealed credential store.
//!
//! The organization's credentials live on disk JWE-sealed to the holder's
//! own sealing key (the headless design §6's sealed store, the dev/staging
//! first milestone: the seal is a P-256 ECDH-ES JWE, the sealing key is a
//! dedicated softkey-held pair, and no record's plaintext ever touches the
//! filesystem). The binding keys themselves never leave the WSCD — the
//! store holds only the credential bytes, their metadata, and the
//! `kid` of the WSCD-held key the credential's `cnf` names.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// One stored credential record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRecord {
    /// The record's stable id (a uuid the store assigns).
    pub id: String,
    /// The credential format (`dc+sd-jwt`, `mso_mdoc`).
    pub format: String,
    /// The credential's own bytes (the compact SD-JWT; the mdoc base64).
    pub credential: String,
    /// The `vct` (SD-JWT) or `doctype` (mdoc) — the type the matcher filters on.
    pub credential_type: String,
    /// The display name, when the issuance metadata carried one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The `kid` of the WSCD-held binding key — the credential's `cnf.jkt`
    /// names the same key's thumbprint. The bytes of the key never reach
    /// the store.
    pub binding_kid: String,
    /// When the record was stored (unix seconds).
    pub stored_at: u64,
}

/// The store's own persisted file: one JWE per line, sealed to the
/// holder's sealing key.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedFile {
    records: Vec<String>,
}

/// The error surface of the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("the sealed store's file is unreadable: {0}")]
    Io(#[from] std::io::Error),
    #[error("the sealed store's file is malformed: {0}")]
    Malformed(String),
    #[error("the seal failed: {0}")]
    Seal(String),
}

/// A file-backed, JWE-sealed credential store.
pub struct SealedStore {
    path: PathBuf,
    seal: Arc<dyn RecordSeal>,
    /// Serializes the read-modify-write transaction of `put`. Atomic rename
    /// protects readers from partial files; this guard protects writers from
    /// losing one another's appended records.
    mutation: std::sync::Mutex<()>,
}

/// The seal: encrypts/decrypts one record's plaintext.
pub trait RecordSeal: Send + Sync {
    fn seal(&self, plaintext: &[u8]) -> Result<String, StoreError>;
    fn unseal(&self, sealed: &str) -> Result<Vec<u8>, StoreError>;
}

impl SealedStore {
    /// Opens (or creates) the store at `path`, sealing with `seal`.
    pub fn open(path: &Path, seal: Arc<dyn RecordSeal>) -> Result<Self, StoreError> {
        let store = Self {
            path: path.to_owned(),
            seal,
            mutation: std::sync::Mutex::new(()),
        };
        store.load()?;
        Ok(store)
    }

    fn load(&self) -> Result<SealedFile, StoreError> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(SealedFile {
                    records: Vec::new(),
                });
            }
            Err(err) => return Err(err.into()),
        };
        if bytes.is_empty() {
            return Ok(SealedFile {
                records: Vec::new(),
            });
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| StoreError::Malformed("the store file is not UTF-8".into()))?;
        let file: SealedFile = serde_json::from_str(&text)
            .map_err(|e| StoreError::Malformed(format!("the store file's JSON: {e}")))?;
        Ok(file)
    }

    fn save(&self, file: &SealedFile) -> Result<(), StoreError> {
        use std::io::Write as _;

        let text = serde_json::to_string(file)
            .map_err(|e| StoreError::Malformed(format!("the store file's JSON: {e}")))?;
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("store.json");
        let temporary = parent.join(format!(".{name}.{}.tmp", uuid_v4()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let result = (|| {
            let mut output = options.open(&temporary)?;
            output.write_all(text.as_bytes())?;
            output.sync_all()?;
            std::fs::rename(&temporary, &self.path)?;
            #[cfg(unix)]
            std::fs::File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }

    /// Lists the stored records (unsealed, in memory).
    pub fn list(&self) -> Result<Vec<StoredRecord>, StoreError> {
        let file = self.load()?;
        let mut records = Vec::with_capacity(file.records.len());
        for sealed in &file.records {
            let plain = self.seal.unseal(sealed)?;
            let record: StoredRecord = serde_json::from_slice(&plain)
                .map_err(|e| StoreError::Malformed(format!("a record's JSON: {e}")))?;
            records.push(record);
        }
        Ok(records)
    }

    /// Stores one record (sealed at rest).
    pub fn put(&self, mut record: StoredRecord) -> Result<StoredRecord, StoreError> {
        let _mutation = self.mutation.lock().map_err(|_| {
            StoreError::Malformed("the sealed store's mutation lock is poisoned".to_owned())
        })?;
        if record.id.is_empty() {
            record.id = uuid_v4();
        }
        record.stored_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        let mut file = self.load()?;
        let plain = serde_json::to_vec(&record)
            .map_err(|e| StoreError::Malformed(format!("the record's JSON: {e}")))?;
        file.records.push(self.seal.seal(&plain)?);
        self.save(&file)?;
        Ok(record)
    }

    /// The record by id.
    pub fn get(&self, id: &str) -> Result<Option<StoredRecord>, StoreError> {
        Ok(self.list()?.into_iter().find(|r| r.id == id))
    }
}

/// A uuid v4, without a dependency for the one function.
pub(crate) fn uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut bytes);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test seal: base64 (the crypto seal is the softkey's JWE, tested
    /// with the wscd integration; the store's logic is seal-agnostic).
    struct B64Seal;

    impl RecordSeal for B64Seal {
        fn seal(&self, plaintext: &[u8]) -> Result<String, StoreError> {
            // A masking "seal": the plaintext never reaches the file as-is.
            let masked: Vec<u8> = plaintext.iter().map(|b| b ^ 0x5a).collect();
            Ok(format!("b64:{}", String::from_utf8_lossy(&masked)))
        }
        fn unseal(&self, sealed: &str) -> Result<Vec<u8>, StoreError> {
            sealed
                .strip_prefix("b64:")
                .map(|t| t.bytes().map(|b| b ^ 0x5a).collect())
                .ok_or_else(|| StoreError::Malformed("not a b64 record".into()))
        }
    }

    #[test]
    fn a_record_round_trips_sealed() {
        let dir = tempfile::tempdir().expect("dir");
        let store =
            SealedStore::open(&dir.path().join("store.json"), Arc::new(B64Seal)).expect("store");
        let stored = store
            .put(StoredRecord {
                id: String::new(),
                format: "dc+sd-jwt".into(),
                credential: "x.y.z".into(),
                credential_type: "uri:eu.ebw.oid.1".into(),
                display_name: Some("EBW-OID".into()),
                binding_kid: "kid-1".into(),
                stored_at: 0,
            })
            .expect("put");
        assert!(
            !stored.id.is_empty() && stored.stored_at > 0,
            "the store stamps id + time"
        );
        let all = store.list().expect("list");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].credential, "x.y.z");
        assert_eq!(
            store
                .get(&stored.id)
                .expect("get")
                .expect("present")
                .binding_kid,
            "kid-1"
        );
    }

    #[test]
    fn the_file_on_disk_holds_no_plaintext() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("store.json");
        let store = SealedStore::open(&path, Arc::new(B64Seal)).expect("store");
        store
            .put(StoredRecord {
                id: String::new(),
                format: "dc+sd-jwt".into(),
                credential: "SECRET-CREDENTIAL".into(),
                credential_type: "t".into(),
                display_name: None,
                binding_kid: "k".into(),
                stored_at: 0,
            })
            .expect("put");
        let disk = std::fs::read_to_string(&path).expect("read");
        assert!(
            !disk.contains("SECRET-CREDENTIAL"),
            "no record plaintext on disk"
        );
    }
}
