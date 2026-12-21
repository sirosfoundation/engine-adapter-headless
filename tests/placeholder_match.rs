// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The placeholder match against the real DCQL shape — the round's four
//! refused presents (2026-12-04) root-caused here: the placeholder read
//! the document's TOP-LEVEL `format`/`meta` (the DCQL carries them at
//! `credentials[0]`, OpenID4VP 1.0 §6.1), which silently no-op'd the
//! vct filter, and — the fatal one — the selection named NO query id,
//! so the engine's required-query check (§6.4.2) answered
//! `no_matching_credential` on EVERY DCQL present regardless of the
//! stored strings. The fix reads the first credential query and names
//! its id; this test holds both against the round's verbatim DCQL and
//! the three-record store the orchestrator isolated (the malformed
//! trailing-tilde original, the stripped re-stores with the old type
//! string, and the aligned vct-typed one — which must be the match).

use engine_adapter_headless::host::HeadlessHost;
use engine_adapter_headless::store::{SealedStore, StoredRecord};
use engine_adapter_headless::JweSeal;
use engine_ports::{Host as _, MatchParams, VerifierInfo};
use std::sync::Arc;

/// The round's verbatim DCQL: one credential query, the id `ebwoid`,
/// the format `dc+sd-jwt`, the vct `uri:eu.ebw.oid.1`, the claims
/// `id` + `name`.
const ROUND_DCQL: &str = r#"{
    "credentials": [{
        "id": "ebwoid",
        "format": "dc+sd-jwt",
        "meta": {"vct_values": ["uri:eu.ebw.oid.1"]},
        "claims": [{"path": ["id"]}, {"path": ["name"]}]
    }]
}"#;

/// A store with the round's three records, in the orchestrator's order:
/// the malformed original first, the stripped re-store with the old type
/// string, the aligned vct-typed one last.
fn three_record_store(dir: &std::path::Path) -> Arc<SealedStore> {
    let seal = JweSeal::open(&dir.join("store.seal")).expect("the seal");
    let store =
        Arc::new(SealedStore::open(&dir.join("store.json"), Arc::new(seal)).expect("the store"));
    let put = |credential: &str, credential_type: &str| {
        store
            .put(StoredRecord {
                id: String::new(),
                format: "dc+sd-jwt".to_owned(),
                credential: credential.to_owned(),
                credential_type: credential_type.to_owned(),
                display_name: None,
                binding_kid: "t0cAvuT1YErYR22GBcX-ZkQ6HE6T8cBy1bOtT12qj0w".to_owned(),
                stored_at: 0,
            })
            .expect("the store-load");
    };
    // The vc-apigw's malformed trailing-tilde form, then the stripped
    // re-stores — the credential payloads are synthetic with the same
    // shape; the strings under test are the real ones.
    put(
        "eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ1cmk6ZXUuZWJ3Lm9pZC4xIn0.c2ln~",
        "ebw_oid",
    );
    put(
        "eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ1cmk6ZXUuZWJ3Lm9pZC4xIn0.c2ln",
        "ebw_oid",
    );
    put(
        "eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ1cmk6ZXUuZWJ3Lm9pZC4xIn0.c2ln",
        "uri:eu.ebw.oid.1",
    );
    store
}

#[tokio::test]
async fn the_placeholder_names_the_query_and_matches_the_vct_typed_record() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let store = three_record_store(dir.path());
    let store_for_list = Arc::clone(&store);
    let policy = Arc::new(engine_adapter_headless::policy::ConsentPolicy::new("", ""));
    let wscd = Arc::new(
        engine_adapter_headless::wscd::Wscd::softkey(dir.path().join("wscd.json"))
            .expect("the wscd"),
    );
    let host = HeadlessHost::new(store, wscd, policy);

    let answer = host
        .request_match(MatchParams {
            flow_id: "flow-repro".to_owned(),
            dcql_query: Some(serde_json::from_str(ROUND_DCQL).expect("the DCQL")),
            scope: String::new(),
            verifier: VerifierInfo {
                name: "The QTSP".to_owned(),
                client_id: "x509_hash:Kh5otZVorg9029W8m40wPRa0azxV8f-rA7NNI8_HgVY".to_owned(),
                client_id_scheme: engine_ports::ClientIdScheme::X509Hash,
                domain: "erds-wb.business-sandbox.cleverbase.io".to_owned(),
                logo_uri: String::new(),
                trusted: true,
                framework: String::new(),
                reason: String::new(),
                trust_context: None,
                registration: None,
            },
            transaction_data: Vec::new(),
            client_metadata: None,
        })
        .await
        .expect("the match answers");

    // THE FIX'S TWO HALVES: the selection names the DCQL query's id
    // (§6.4.2 — the engine's required-query check reads it), and the
    // match is the ALIGNED record (the vct filter reads
    // credentials[0].meta now, so the two 'ebw_oid'-typed records do
    // not match and the malformed original is never first).
    assert_eq!(answer.selections.len(), 1, "one query, one selection");
    assert_eq!(
        answer.selections[0].credential_query_id, "ebwoid",
        "the selection names the query it satisfies: {:?}",
        answer.selections
    );
    let record = serde_json::to_value(&answer.selections[0]).expect("the selection serializes");
    let credential_id = record["credential_id"].as_str().expect("the id");
    let listed = SealedStore::list(store_for_list.as_ref()).expect("the store lists");
    let matched_record = listed
        .iter()
        .find(|r| r.id == credential_id)
        .expect("the selected record is in the store");
    assert_eq!(
        matched_record.credential_type, "uri:eu.ebw.oid.1",
        "the match is the ALIGNED record, not the malformed original"
    );
}
