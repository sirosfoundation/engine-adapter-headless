// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Join destinations are constrained to HTTPS public addresses in the
//! configured relay-token audience. Refusals happen before any network write.

mod support;

use std::sync::{Arc, Mutex};

use serde_json::json;

#[derive(Default)]
struct RelaySpy {
    path: Mutex<Option<String>>,
    authorization: Mutex<Option<String>>,
}

async fn relay_spy() -> (String, Arc<RelaySpy>) {
    let spy = Arc::new(RelaySpy::default());
    let route_spy = spy.clone();
    let router = axum::Router::new().fallback(
        move |request: axum::http::Request<axum::body::Body>| async move {
            let (parts, _) = request.into_parts();
            *route_spy.path.lock().unwrap_or_else(|p| p.into_inner()) =
                Some(parts.uri.path().to_owned());
            *route_spy
                .authorization
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = parts
                .headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            axum::Json(json!({"jsonrpc": "2.0", "id": 1, "result": {}}))
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("an ephemeral port");
    let address = listener.local_addr().expect("the address");
    tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, router).await {
            eprintln!("the stub relay ended: {error}");
        }
    });
    (format!("http://{address}/wmp"), spy)
}

fn invitation(relay: &str) -> String {
    format!(
        "wmp://invite?data={}",
        siros_codec::base64url::encode(
            json!({
                "provider": "test-relay",
                "sender": "x509:san:dns:relay.example",
                "nonce": "test-nonce",
                "relay": relay,
            })
            .to_string()
            .as_bytes(),
        )
    )
}

async fn join(base: &str, relay: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{base}/join"))
        .bearer_auth(support::admin_token("join"))
        .json(&json!({"invitation_uri": invitation(relay)}))
        .send()
        .await
        .expect("join response")
}

#[tokio::test]
async fn a_plaintext_loopback_relay_is_refused_without_a_request() {
    let (relay, spy) = relay_spy().await;
    let base = support::serve_admin_api_with_relay(&relay, "DO-NOT-LEAK").await;
    let response = join(&base, &relay).await;
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    assert!(spy.path.lock().unwrap_or_else(|p| p.into_inner()).is_none());
    assert!(spy
        .authorization
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .is_none());
}

#[tokio::test]
async fn another_origin_is_refused_without_leaking_the_relay_bearer() {
    let (invited_relay, spy) = relay_spy().await;
    // A different origin, also local so the test proves refusal without any
    // dependence on a public DNS or TLS service.
    let base = support::serve_admin_api_with_relay("http://127.0.0.1:1/wmp", "DO-NOT-LEAK").await;
    let response = join(&base, &invited_relay).await;
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    let body = response.text().await.expect("refusal text");
    assert!(!body.contains("DO-NOT-LEAK"));
    assert!(spy.path.lock().unwrap_or_else(|p| p.into_inner()).is_none());
    assert!(spy
        .authorization
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .is_none());
}
