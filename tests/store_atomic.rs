//! The sealed store's transaction boundary: concurrent writers must not drop
//! records, and readers see only complete, owner-only files.

use std::sync::{Arc, Barrier};

use base64::Engine as _;
use engine_adapter_headless::store::{RecordSeal, SealedStore, StoreError, StoredRecord};

struct Base64Seal;

impl RecordSeal for Base64Seal {
    fn seal(&self, plaintext: &[u8]) -> Result<String, StoreError> {
        Ok(base64::engine::general_purpose::STANDARD.encode(plaintext))
    }

    fn unseal(&self, sealed: &str) -> Result<Vec<u8>, StoreError> {
        base64::engine::general_purpose::STANDARD
            .decode(sealed)
            .map_err(|error| StoreError::Malformed(error.to_string()))
    }
}

fn record(number: usize) -> StoredRecord {
    StoredRecord {
        id: String::new(),
        format: "dc+sd-jwt".to_owned(),
        credential: format!("credential-{number}"),
        credential_type: "example".to_owned(),
        display_name: None,
        binding_kid: "key-1".to_owned(),
        stored_at: 0,
    }
}

#[test]
fn concurrent_puts_preserve_every_record() {
    let directory = tempfile::tempdir().expect("temporary store directory");
    let store = Arc::new(
        SealedStore::open(&directory.path().join("store.json"), Arc::new(Base64Seal))
            .expect("store opens"),
    );
    let barrier = Arc::new(Barrier::new(9));
    let mut workers = Vec::new();
    for worker in 0..8 {
        let store = store.clone();
        let barrier = barrier.clone();
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            for offset in 0..8 {
                store
                    .put(record(worker * 8 + offset))
                    .expect("concurrent put succeeds");
            }
        }));
    }
    barrier.wait();
    for worker in workers {
        worker.join().expect("writer finishes");
    }

    let records = store.list().expect("the complete store reads");
    assert_eq!(records.len(), 64, "no concurrent writer lost a record");
    let ids: std::collections::BTreeSet<_> = records.iter().map(|record| &record.id).collect();
    assert_eq!(ids.len(), 64);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(directory.path().join("store.json"))
            .expect("store metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the renamed store is owner-only");
    }
}
