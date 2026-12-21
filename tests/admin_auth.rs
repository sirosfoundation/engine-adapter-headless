//! Every credential, key, join and presentation administration route requires
//! an audience-checked bearer token with its own operation scope.

mod support;

#[tokio::test]
async fn unauthenticated_admin_requests_are_refused() {
    let base = support::serve_admin_api().await;
    let client = reqwest::Client::new();
    let cases = [
        (reqwest::Method::GET, "/status"),
        (reqwest::Method::GET, "/store/credentials"),
        (reqwest::Method::GET, "/flows/flow-1/events"),
        (reqwest::Method::POST, "/keys/generate"),
        (reqwest::Method::POST, "/keys/sign"),
        (reqwest::Method::POST, "/store/credentials"),
        (reqwest::Method::POST, "/join"),
        (reqwest::Method::POST, "/present"),
    ];
    for (method, path) in cases {
        let response = client
            .request(method, format!("{base}{path}"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("admin response");
        assert_eq!(
            response.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "{path} accepted an anonymous request"
        );
    }

    // Liveness is the one non-administrative route and reveals no state.
    let health = client
        .get(format!("{base}/healthz"))
        .send()
        .await
        .expect("health response");
    assert_eq!(health.status(), reqwest::StatusCode::OK);
}

#[tokio::test]
async fn audience_and_operation_scopes_are_enforced() {
    let base = support::serve_admin_api().await;
    let client = reqwest::Client::new();
    let wrong_audience = client
        .get(format!("{base}/status"))
        .bearer_auth(support::admin_token_for_audience(
            "https://attacker.example",
            "read",
        ))
        .send()
        .await
        .expect("audience refusal");
    assert_eq!(wrong_audience.status(), reqwest::StatusCode::UNAUTHORIZED);

    for (path, body) in [
        ("/keys/sign", serde_json::json!({})),
        ("/join", serde_json::json!({})),
        ("/present", serde_json::json!({})),
    ] {
        let response = client
            .post(format!("{base}{path}"))
            .bearer_auth(support::admin_token("read"))
            .json(&body)
            .send()
            .await
            .expect("scope refusal");
        assert_eq!(
            response.status(),
            reqwest::StatusCode::FORBIDDEN,
            "a read token authorized {path}"
        );
    }
    let write = client
        .post(format!("{base}/store/credentials"))
        .bearer_auth(support::admin_token("read"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("write-scope refusal");
    assert_eq!(write.status(), reqwest::StatusCode::FORBIDDEN);
}
