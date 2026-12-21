// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The admin API's signing surface: the raw ES256 the custodian answers
//! must verify against the SAME key's public JWK — the one /keys/generate
//! returned, the one the issuer binds into the credential's cnf — with the
//! JWS's own verifying form as the oracle (jose-rs's ES256, an independent
//! implementation of RFC 7515). The external orchestration's OpenID4VCI
//! 1.0 §7.5.1 proof JWT is exactly this signature over
//! `<b64url(header)>.<b64url(payload)>`; an unknown key must refuse.

mod support;

#[tokio::test]
async fn the_sign_route_answers_a_signature_verifying_against_the_public_jwk() {
    let base = support::serve_admin_api().await;
    let client = reqwest::Client::new();

    let generated: serde_json::Value = client
        .post(format!("{base}/keys/generate"))
        .bearer_auth(support::admin_token("sign"))
        .send()
        .await
        .expect("the generate answers")
        .json()
        .await
        .expect("the generate is JSON");
    let kid = generated["kid"].as_str().unwrap_or_default().to_owned();
    assert!(!kid.is_empty(), "the generate answered a kid: {generated}");
    let jwk = generated["jwk"].clone();

    // The §7.5.1 TBS shape: `<b64url(header)>.<b64url(payload)>` — the
    // exact bytes the orchestration sends for the proof's signature.
    let header = serde_json::json!({"alg": "ES256"}).to_string();
    let payload = b"the proof's to-be-signed bytes".as_slice();
    let tbs = format!(
        "{}.{}",
        siros_codec::base64url::encode(header.as_bytes()),
        siros_codec::base64url::encode(payload),
    );

    let signed: serde_json::Value = client
        .post(format!("{base}/keys/sign"))
        .bearer_auth(support::admin_token("sign"))
        .json(&serde_json::json!({
            "kid": kid,
            "data": siros_codec::base64url::encode(tbs.as_bytes()).into_string(),
        }))
        .send()
        .await
        .expect("the sign answers")
        .json()
        .await
        .expect("the sign is JSON");
    let signature = signed["signature"].as_str().unwrap_or_default();
    assert!(
        !signature.is_empty(),
        "the sign answered a signature: {signed}"
    );

    // The oracle: the assembled JWS verifies against the key's public JWK,
    // and the verified payload is the TBS's payload segment.
    let token = format!("{tbs}.{signature}");
    let public = jose_rs::jwk::Jwk::from_json(&jwk.to_string()).expect("the public JWK parses");
    let verified = jose_rs::jws::compact::verify_with_jwk(&public, &token)
        .expect("the signature verifies against the public JWK");
    assert_eq!(verified, payload.to_vec());

    // An unknown key refuses: the custodian signs nothing for a key it
    // does not hold.
    let refused = client
        .post(format!("{base}/keys/sign"))
        .bearer_auth(support::admin_token("sign"))
        .json(&serde_json::json!({
            "kid": "a-key-the-wscd-does-not-hold",
            "data": siros_codec::base64url::encode(b"anything").into_string(),
        }))
        .send()
        .await
        .expect("the sign answers");
    assert!(
        refused.status().is_server_error(),
        "an unknown kid must refuse, not sign: {}",
        refused.status()
    );
}
