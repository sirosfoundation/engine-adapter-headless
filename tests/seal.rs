// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The sealed store's REAL seal — the round-trip and the boot stability
//! the store's persistence promises, over `JweSeal` itself. Found by
//! the CLI wallet session's token work (2026-12-04): a seal over the
//! WSCD's public half could neither seal (jose-rs's one-shot encrypt
//! requires the JWK's `alg`) nor unseal (ECDH-ES needs the private
//! half), and the WSCD's per-call key generation would have orphaned
//! the store at every boot. The unit tests' B64 stub hid all of it —
//! the stub's own comment named this test as the missing one.

use std::sync::Arc;

use engine_adapter_headless::store::{SealedStore, StoredRecord};
use engine_adapter_headless::JweSeal;

#[test]
fn the_seal_round_trips_and_survives_the_reboot() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let seal_path = dir.path().join("store.seal");
    let store_path = dir.path().join("store.json");

    // Boot one: the pair mints 0600, a record seals into the store.
    let seal = JweSeal::open(&seal_path).expect("the first boot's seal");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&seal_path)
            .expect("the seal file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the seal's private half is 0600");
    }
    let store = SealedStore::open(&store_path, Arc::new(seal)).expect("the store opens");
    let record = store
        .put(StoredRecord {
            id: String::new(),
            format: "dc+sd-jwt".to_owned(),
            credential: "eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ0aGUgc2VhbCJ9.c2ln".to_owned(),
            credential_type: "urn:ewb:ebw-oid".to_owned(),
            display_name: Some("The EBW-OID".to_owned()),
            binding_kid: "key-1".to_owned(),
            stored_at: 0,
        })
        .expect("the record seals");
    let id = record.id.clone();
    assert!(!id.is_empty(), "the store assigned the record's id");

    // Boot two: the SAME key file (no fresh pair) opens what boot one
    // sealed — the reboot stability the per-call WSCD generation could
    // never give.
    let seal = JweSeal::open(&seal_path).expect("the second boot's seal");
    let store = SealedStore::open(&store_path, Arc::new(seal)).expect("the store reopens");
    let reopened = store
        .get(&id)
        .expect("the read")
        .expect("the sealed record survived the reboot");
    assert_eq!(reopened.credential_type, "urn:ewb:ebw-oid");
    assert_eq!(reopened.binding_kid, "key-1");
    assert_eq!(
        reopened.credential,
        "eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ0aGUgc2VhbCJ9.c2ln"
    );

    // The seal's public view carries no private half.
    let public = JweSeal::open(&seal_path).expect("the seal").public_jwk();
    assert!(
        public.get("d").is_none(),
        "the public view omits the private half: {public}"
    );
    assert_eq!(
        public.get("alg").and_then(|v| v.as_str()),
        Some("ECDH-ES"),
        "the key pins its key-management algorithm"
    );
}
