// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The headless presenter's transaction-data binding (wmp-openid4x
//! §3.2.5; EC TS12 v1.0.1 §3.6): the KB-JWT the presenter assembles over
//! a served entry carries the digest the verifier verifies — the
//! verifier's own hash crate (siros-verifier-core src/sdjwt.rs: sha2
//! over the raw ASCII bytes, base64url without padding) computes the
//! expected value, so the composition is checked across the two sides of
//! the repo boundary — and, under a TS12 rulebook, §3.6's `jti`,
//! `response_mode` and `amr`. Every refusal is the transaction refusal
//! (`UNSUPPORTED_TRANSACTION_DATA` → the verifier's
//! `invalid_transaction_data`): never a presentation that binds nothing,
//! never a KB the verifier's check would refuse.

use std::sync::Arc;

use base64::Engine as _;
use serde_json::{json, Value};

use engine_adapter_headless::host::{parse_amr_factors, HeadlessHost};
use engine_adapter_headless::store::{SealedStore, StoredRecord};
use engine_adapter_headless::wscd::Wscd;
use engine_adapter_headless::JweSeal;
use engine_ports::{
    Host as _, SigningKeyParams, VpParams, VpResult, VpSelection, VpVerifiedRequest,
};
use siros_transaction_data::{Amr, Factor, Inherence, Knowledge, Possession};
use siros_wscd_manager::Algorithm;

/// The SCA Attestation query the verifier's TS12 deployment arms (EC
/// TS12 v1.0.1 §1.2: this version covers SD-JWT VC), with a second
/// credential query for the refusal fixture.
fn sca_query(with_other: bool) -> Value {
    let mut credentials = vec![json!({
        "id": "pay",
        "format": "dc+sd-jwt",
        "meta": {"vct_values": ["https://psd2.standard.org/payment_account"]}
    })];
    if with_other {
        credentials.push(json!({
            "id": "other",
            "format": "dc+sd-jwt",
            "meta": {"vct_values": ["https://psd2.standard.org/payment_account"]}
        }));
    }
    json!({ "credentials": credentials })
}

/// The base64url of `value`'s JSON text — a `transaction_data` entry the
/// verifier's array carried (EC TS12 v1.0.1 §4.2).
fn entry(value: Value) -> String {
    jose_rs::base64url::encode(value.to_string().as_bytes())
}

/// The payment entry of EC TS12 v1.0.1 §4.3.1 — the four §4.2 members,
/// carrying its `transaction_data_hashes_alg`.
fn ts12_payment_entry(credential_ids: &[&str]) -> String {
    entry(json!({
        "type": "urn:eudi:sca:payment:1",
        "credential_ids": credential_ids,
        "transaction_data_hashes_alg": ["sha-256"],
        "payload": {
            "transaction_id": "tx-0001",
            "payee": {"name": "Example Shop AB", "id": "SE1234567890"},
            "currency": "EUR",
            "amount": 49.99
        }
    }))
}

/// The engine's other allow-listed type (`owf_payment_initiation`), in
/// the §4.2 shape without the per-entry alg (OpenID4VP B.3.3.1's
/// default sha-256 then governs the hash).
fn owf_payment_entry() -> String {
    entry(json!({
        "type": "owf_payment_initiation",
        "credential_ids": ["pay"],
        "payload": {
            "transaction_id": "tx-0002",
            "payee": {"name": "Example Shop AB", "id": "SE1234567890"},
            "currency": "EUR",
            "amount": 19.99
        }
    }))
}

/// The host over a fresh store and WSCD holding one SCA-shaped SD-JWT
/// VC, its TS12 presentations claiming `amr` when the policy parses.
async fn host(dir: &std::path::Path, amr: Option<Amr>) -> (HeadlessHost, String) {
    let (host, credential_id, _) = host_with_key(dir, amr, Algorithm::ES256).await;
    (host, credential_id)
}

/// [`host`] with a binding key of `algorithm`; also answers the key's
/// `kid` and public JWK.
async fn host_with_key(
    dir: &std::path::Path,
    amr: Option<Amr>,
    algorithm: Algorithm,
) -> (HeadlessHost, String, (String, Value)) {
    let wscd = Arc::new(Wscd::softkey(dir.join("wscd.json")).expect("the wscd"));
    let (kid, holder_public) = wscd
        .generate_key(algorithm)
        .await
        .expect("the binding key mints");
    // The SCA attestation's stand-in: an issuer JWT holder-bound to the
    // WSCD's key, in the key-binding form (the trailing `~`, RFC 9901
    // §4.1). The issuer signature leg is each side's own tested surface;
    // this suite pins the transaction binding.
    let mut issuer_key = jose_rs::jwk::generate_ec("P-256").expect("the issuer key mints");
    issuer_key.alg = Some("ES256".to_owned());
    let mut header = jose_rs::header::JoseHeader::new("ES256");
    header.typ = Some("dc+sd-jwt".to_owned());
    let payload = json!({
        "iss": "https://psd2.issuer.example",
        "iat": 1_000,
        "vct": "https://psd2.standard.org/payment_account",
        "cnf": {"jwk": holder_public},
        "_sd_alg": "sha-256",
    });
    let mut options = jose_rs::jws::compact::SignOptions::default();
    options.allow_key_reference_headers = false;
    let issuer_jwt = jose_rs::jws::compact::sign_with_jwk_options(
        &issuer_key,
        payload.to_string().as_bytes(),
        &header,
        &options,
    )
    .expect("the issuer signs");
    let seal = JweSeal::open(&dir.join("store.seal")).expect("the seal");
    let store =
        Arc::new(SealedStore::open(&dir.join("store.json"), Arc::new(seal)).expect("the store"));
    let record = store
        .put(StoredRecord {
            id: String::new(),
            format: "dc+sd-jwt".to_owned(),
            credential: format!("{issuer_jwt}~"),
            credential_type: "https://psd2.standard.org/payment_account".to_owned(),
            display_name: Some("SCA Attestation".to_owned()),
            binding_kid: kid.clone(),
            stored_at: 0,
        })
        .expect("the record stores");
    let policy = Arc::new(engine_adapter_headless::policy::ConsentPolicy::new("", ""));
    let host = HeadlessHost::with_amr(store, wscd, policy, amr);
    (host, record.id, (kid, holder_public))
}

/// The presentation ask over `entries`: the SCA credential answering the
/// `pay` query, the request as the engine verified it.
fn ask(entries: &[String], query: Value, credential_id: &str) -> VpParams {
    VpParams {
        flow_id: "flow-ts12-present".to_owned(),
        audience: "x509_hash:Kh5otZVorg9029W8m40wPRa0azxV8f-rA7NNI8_HgVY".to_owned(),
        nonce: "ts12-nonce-1".to_owned(),
        selections: vec![VpSelection {
            credential_query_id: "pay".to_owned(),
            credential_id: credential_id.to_owned(),
            disclosed_claims: Vec::new(),
        }],
        response_uri: "https://verifier.example/response".to_owned(),
        verifier_jwk_thumbprint: String::new(),
        verifier_session_id: String::new(),
        transaction_data: entries.to_vec(),
        dcql_query: Some(query),
        origin: String::new(),
        verified_request: Some(VpVerifiedRequest {
            client_id: "x509_hash:Kh5otZVorg9029W8m40wPRa0azxV8f-rA7NNI8_HgVY".to_owned(),
            client_id_scheme: "x509_hash".to_owned(),
            response_mode: "direct_post".to_owned(),
            response_uri: "https://verifier.example/response".to_owned(),
            signed: true,
            signature_verification: "verified".to_owned(),
            request_jwt: None,
        }),
        response_encryption: None,
    }
}

/// The KB-JWT claims of the presented token: the segment after the last
/// `~`, decoded — the verifier's `split` reads the same segment
/// (siros-verifier-core src/sdjwt.rs).
fn kb_claims(vp: &VpResult) -> Value {
    let kb = vp.vp_token.rsplit('~').next().unwrap_or_default();
    let payload = kb.split('.').nth(1).unwrap_or_default();
    let decoded = jose_rs::base64url::decode(payload).expect("the KB payload decodes");
    serde_json::from_slice(&decoded).expect("the KB claims are JSON")
}

/// The digest the verifier expects for a served entry (siros-verifier-core
/// src/sdjwt.rs, `td_hash`: sha2 over the raw ASCII bytes, base64url
/// without padding) — the verifier's own hash crate, not the wallet's.
fn verifier_digest(raw: &str) -> String {
    use sha2::Digest as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(raw.as_bytes()))
}

/// The KB of a TS12 presentation carries the served entry's digest — the
/// digest the verifier computes by its own crate — and §3.6's claims:
/// the alg the entry carried (B.3.3.1), a fresh string `jti`
/// (the Authentication Code), the request's `response_mode`, and the
/// standing policy's `amr` factors, one `{category: method}` object per
/// factor (EC TS12 v1.0.1 §3.6; wmp-openid4x §3.2.5 requirement 1).
#[tokio::test]
async fn a_ts12_entry_binds_its_digest_and_the_section_3_6_claims() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let amr = parse_amr_factors("possession:key_in_remote_wscd,knowledge:pin_6_or_more_digits")
        .expect("the standing policy parses");
    let (host, credential_id) = host(dir.path(), amr).await;
    let entries = vec![ts12_payment_entry(&["pay"])];
    let vp = host
        .request_vp(ask(&entries, sca_query(false), &credential_id))
        .await
        .expect("the TS12 presentation signs");
    assert_eq!(vp.refusal, None, "the binding succeeds");

    let kb = kb_claims(&vp);
    assert_eq!(
        kb["transaction_data_hashes"],
        json!([verifier_digest(&entries[0])]),
        "the digest of the raw entry, the verifier's own computation"
    );
    assert_eq!(
        kb["transaction_data_hashes_alg"], "sha-256",
        "the entry carried its hashes_alg (EC TS12 §4.2; B.3.3.1 repeats it)"
    );
    let jti = kb["jti"].as_str().unwrap_or_default();
    assert!(!jti.is_empty(), "a fresh jti — the Authentication Code");
    assert_eq!(kb["response_mode"], "direct_post", "the request's own mode");
    let amr = kb["amr"].as_array().expect("the amr factors");
    assert!(amr.len() >= 2, "two factors (EC TS12 §3.6)");
    let categories: Vec<&str> = amr
        .iter()
        .filter_map(|factor| {
            let object = factor.as_object()?;
            if object.len() != 1 {
                return None;
            }
            object.keys().next().map(String::as_str)
        })
        .collect();
    assert_eq!(
        categories.len(),
        amr.len(),
        "each amr entry is one {{category: method}} object: {amr:?}"
    );
    assert!(
        categories[0] != categories[1],
        "two different authentication categories (PSD2)"
    );
}

/// The generic rulebook binds the digest and nothing else: an
/// `owf_payment_initiation` entry — not a TS12 type — puts its hash in
/// the KB, names no alg (the entry carried none: B.3.3.1's default
/// governs), and claims none of §3.6's TS12 members.
#[tokio::test]
async fn a_generic_entry_binds_its_digest_only() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let amr = parse_amr_factors("inherence:face_device,possession:other")
        .expect("the standing policy parses");
    let (host, credential_id) = host(dir.path(), amr).await;
    let entries = vec![owf_payment_entry()];
    let vp = host
        .request_vp(ask(&entries, sca_query(false), &credential_id))
        .await
        .expect("the presentation signs");

    let kb = kb_claims(&vp);
    assert_eq!(
        kb["transaction_data_hashes"],
        json!([verifier_digest(&entries[0])]),
        "the digest of the raw entry"
    );
    assert!(
        kb.get("transaction_data_hashes_alg").is_none(),
        "no per-entry alg, no claim (B.3.3.1)"
    );
    assert!(
        kb.get("jti").is_none(),
        "the generic rulebook claims no jti"
    );
    assert!(
        kb.get("response_mode").is_none(),
        "the generic rulebook claims no response_mode"
    );
    assert!(
        kb.get("amr").is_none(),
        "the generic rulebook claims no amr"
    );
}

/// An ask without transaction data produces the standard KB, unchanged:
/// the four RFC 9901 §4.3 claims and nothing else — the composition
/// holds both ways of §3.2.5's premise (a request that served nothing is
/// answered without the hashes, which the verifier's own check demands).
#[tokio::test]
async fn a_present_without_transaction_data_keeps_the_standard_kb() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let amr = parse_amr_factors("possession:key_in_remote_wscd,knowledge:pin_6_or_more_digits")
        .expect("the standing policy parses");
    let (host, credential_id) = host(dir.path(), amr).await;
    let vp = host
        .request_vp(ask(&[], sca_query(false), &credential_id))
        .await
        .expect("the presentation signs");
    assert_eq!(vp.refusal, None);

    let kb = kb_claims(&vp);
    let object = kb.as_object().expect("the KB claims are an object");
    let mut names: Vec<&str> = object.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["aud", "iat", "nonce", "sd_hash"],
        "exactly the standard claims (RFC 9901 §4.3)"
    );
}

/// A TS12 presentation without a standing amr policy refuses
/// (fail-closed): the holder claims no factor it cannot back, the
/// refusal is the allowlisted `UNSUPPORTED_TRANSACTION_DATA` — the
/// verifier is answered `invalid_transaction_data` — and no presentation
/// that binds nothing crosses (wmp-openid4x §2.3, requirement 3).
#[tokio::test]
async fn a_ts12_present_without_a_configured_amr_refuses() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let (host, credential_id) = host(dir.path(), None).await;
    let entries = vec![ts12_payment_entry(&["pay"])];
    let vp = host
        .request_vp(ask(&entries, sca_query(false), &credential_id))
        .await
        .expect("the refusal answers, not a transport fault");
    assert_eq!(
        vp.refusal,
        Some(engine_ports::SignRefusal::unsupported_transaction_data()),
        "the transaction refusal, never a partial presentation"
    );
    assert!(vp.vp_token.is_empty(), "nothing is presented");
}

/// An entry the presented credential does not take refuses: the served
/// entry names another query, so the presented credential would bind
/// nothing — a KB the verifier's own check refuses (it demands the
/// hashes of what it served) — and the presenter never builds it.
#[tokio::test]
async fn an_entry_the_presented_credential_does_not_take_refuses() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let amr = parse_amr_factors("possession:key_in_remote_wscd,knowledge:pin_6_or_more_digits")
        .expect("the standing policy parses");
    let (host, credential_id) = host(dir.path(), amr).await;
    let entries = vec![ts12_payment_entry(&["other"])];
    let vp = host
        .request_vp(ask(&entries, sca_query(true), &credential_id))
        .await
        .expect("the refusal answers, not a transport fault");
    assert_eq!(
        vp.refusal,
        Some(engine_ports::SignRefusal::unsupported_transaction_data()),
        "no KB without the binding crosses"
    );
    assert!(vp.vp_token.is_empty(), "nothing is presented");
}

/// The standing amr policy's configuration text (EC TS12 v1.0.1 §3.6)
/// parses at load — known answers in one table: the factors it names,
/// the unconfigured empty text, and every refusal.
#[test]
fn the_standing_amr_policy_parses_at_load() {
    let policy = parse_amr_factors("possession:key_in_remote_wscd,knowledge:pin_6_or_more_digits")
        .expect("the policy parses")
        .expect("configured");
    assert_eq!(
        policy.factors(),
        &[
            Factor::Possession(Possession::KeyInRemoteWscd),
            Factor::Knowledge(Knowledge::Pin6OrMoreDigits),
        ],
        "the factors in the text's order"
    );
    assert_eq!(
        parse_amr_factors("  ").expect("the empty text parses"),
        None,
        "the unconfigured state"
    );
    assert!(
        parse_amr_factors("possession:key_in_remote_wscd").is_err(),
        "one category is no SCA policy (§3.6: at least two)"
    );
    assert!(
        parse_amr_factors("possession:key_in_remote_wscd,biometrics:face").is_err(),
        "an unknown category refuses the load"
    );
    assert!(
        parse_amr_factors("possession:key_in_your_pocket").is_err(),
        "an unknown method refuses the load"
    );
    assert!(
        parse_amr_factors("possession key_in_remote_wscd").is_err(),
        "a pair without its colon refuses the load"
    );
    assert!(
        parse_amr_factors("inherence:face_device,inherence:fingerprint_device").is_err(),
        "two factors of one category refuse the load (Amr: two categories)"
    );
    let inherence = parse_amr_factors("inherence:face_device,knowledge:other")
        .expect("the inherence policy parses")
        .expect("configured");
    assert_eq!(
        inherence.factors(),
        &[
            Factor::Inherence(Inherence::FaceDevice),
            Factor::Knowledge(Knowledge::Other),
        ],
    );
}

/// The KB-JWT is signed in the binding key's own algorithm: an ES384 key
/// gives an `ES384` header and a signature that verifies under its P-384
/// JWK.
#[tokio::test]
async fn an_es384_binding_key_signs_an_es384_kb_jwt() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let (host, credential_id, (_, holder_public)) =
        host_with_key(dir.path(), None, Algorithm::ES384).await;
    let vp = host
        .request_vp(ask(&[], sca_query(false), &credential_id))
        .await
        .expect("the presentation signs");
    assert_eq!(vp.refusal, None);
    let kb = vp.vp_token.rsplit('~').next().unwrap_or_default();
    let header = jose_rs::base64url::decode(kb.split('.').next().unwrap_or_default())
        .expect("the KB header decodes");
    let header: Value = serde_json::from_slice(&header).expect("the KB header is JSON");
    assert_eq!(header["alg"], "ES384");
    let jwk: jose_rs::jwk::Jwk = serde_json::from_value(holder_public).expect("the holder JWK");
    jose_rs::jws::compact::verify_with_jwk(&jwk, kb).expect("the KB verifies under the P-384 key");
}

fn signing_key_ask(kid: &str, algorithm: &str) -> SigningKeyParams {
    SigningKeyParams {
        flow_id: "flow-key".to_owned(),
        credential_configuration_id: None,
        key_id: Some(kid.to_owned()),
        fresh: false,
        algorithm: algorithm.to_owned(),
    }
}

/// The signing-key ask answers the named key only when it is of the
/// requested algorithm; another algorithm, or an unknown name, is
/// refused.
#[tokio::test]
async fn the_signing_key_answers_only_its_own_algorithm() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let (host, _, (kid, holder_public)) = host_with_key(dir.path(), None, Algorithm::ES384).await;
    let answer = host
        .request_signing_key(signing_key_ask(&kid, "ES384"))
        .await
        .expect("the ES384 key answers");
    assert_eq!(answer.jwk, holder_public);
    assert_eq!(answer.jwk["crv"], "P-384");
    for refused in ["ES256", "RS256"] {
        assert!(
            host.request_signing_key(signing_key_ask(&kid, refused))
                .await
                .is_err(),
            "an {refused} ask for an ES384 key is refused"
        );
    }
}
