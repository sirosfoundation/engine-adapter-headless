//! The consent PDP receives the verified peer and the complete disclosure
//! context, as required by the headless holder's per-verifier policy model.

use std::io::{Read as _, Write as _};

use engine_adapter_headless::policy::ConsentPolicy;
use engine_ports::{ClientIdScheme, ConsentParams, VerifierInfo};

#[tokio::test]
async fn authzen_binds_consent_to_the_verifier() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("PDP listener");
    let address = listener.local_addr().expect("PDP address");
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("policy request");
        let mut request = Vec::new();
        let mut buffer = [0u8; 2048];
        loop {
            let count = stream.read(&mut buffer).expect("request bytes");
            if count == 0 {
                break;
            }
            request.extend_from_slice(buffer.get(..count).unwrap_or_default());
            let header_end = request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map(|position| position + 4);
            if let Some(header_end) = header_end {
                let headers =
                    String::from_utf8_lossy(request.get(..header_end).unwrap_or_default());
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if request.len() >= header_end + content_length {
                    break;
                }
            }
        }
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"decision\":true}",
            )
            .expect("policy response");
        request
    });

    let policy = ConsentPolicy::new(&format!("http://{address}"), "");
    let decision = policy
        .decide_disclosure(&ConsentParams {
            flow_id: "flow-1".to_owned(),
            verifier: VerifierInfo {
                name: "Verifier".to_owned(),
                client_id: "x509_san_dns:verifier.example".to_owned(),
                client_id_scheme: ClientIdScheme::X509SanDns,
                domain: "verifier.example".to_owned(),
                logo_uri: String::new(),
                trusted: true,
                framework: "registry".to_owned(),
                reason: "registered".to_owned(),
                trust_context: Some(serde_json::json!({"verifier_ids": ["registry-entry-1"]})),
                registration: None,
            },
            purpose: "age verification".to_owned(),
            requested_claims: vec!["birth_date".to_owned()],
            transaction_data: vec!["transaction-entry".to_owned()],
        })
        .await
        .expect("the policy permits");
    assert!(decision.consented);

    let request = server.join().expect("PDP server finishes");
    let body_start = request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("HTTP headers")
        + 4;
    let body: serde_json::Value =
        serde_json::from_slice(request.get(body_start..).unwrap_or_default())
            .expect("AuthZEN JSON");
    for side in ["subject", "resource"] {
        assert_eq!(
            body[side]["verifier"]["client_id"],
            "x509_san_dns:verifier.example"
        );
        assert_eq!(body[side]["verifier"]["client_id_scheme"], "x509_san_dns");
        assert_eq!(body[side]["verifier"]["trusted"], true);
        assert_eq!(
            body[side]["verifier"]["trust_context"]["verifier_ids"][0],
            "registry-entry-1"
        );
    }
    assert_eq!(body["resource"]["claims"][0], "birth_date");
    assert_eq!(body["resource"]["purpose"], "age verification");
    assert_eq!(body["resource"]["transaction_data"][0], "transaction-entry");
}
