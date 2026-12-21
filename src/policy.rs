// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The consent policy: the headless holder's answer to the engine's
//! consent ask — AuthZEN to the PDP, fail-closed (the design §5: SPOCP
//! rules where a human wallet asks its user; a transport error, an
//! unconfigured PDP, or a denial are all refusals, never a silent yes).

use engine_ports::{ConsentParams, ConsentResult, HostError};
use serde_json::json;

/// The PDP's answer to a disclosure ask.
pub struct ConsentPolicy {
    client: reqwest::Client,
    url: String,
    token: Option<String>,
}

impl ConsentPolicy {
    /// The policy endpoint (go-trust's `/v1/evaluate`, or the wallet
    /// backend's proxy of it). An EMPTY URL is the unconfigured state —
    /// every ask refuses (fail-closed), so a deployment that wants any
    /// disclosure must name its policy.
    pub fn new(url: &str, token: &str) -> Self {
        Self {
            client: reqwest::Client::builder()
                .use_rustls_tls()
                .build()
                .unwrap_or_default(),
            url: url.trim_end_matches('/').to_owned(),
            token: (!token.is_empty()).then(|| token.to_owned()),
        }
    }

    /// Whether the PDP is configured at all.
    pub fn configured(&self) -> bool {
        !self.url.is_empty()
    }

    /// The disclosure decision: the credential-verifier evaluation the
    /// engine's trust side runs, mirrored for the consent — the subject
    /// is the wallet's own disclosure action, the resource the claims.
    pub async fn decide_disclosure(
        &self,
        params: &ConsentParams,
    ) -> Result<ConsentResult, HostError> {
        if !self.configured() {
            return Err(HostError::Cannot(
                "the headless holder's consent policy is not configured: every disclosure refuses (fail-closed)".to_owned(),
            ));
        }
        // The PDP's own profile (the AuthZEN Trust Registry Profile,
        // go-trust pkg/authzen/types.go): subject.id == resource.id on
        // every evaluation surface. The consent's holder-vs-claims
        // split was refused by the profile's validation itself (the
        // round's live finding, 2026-12-04). The reshape: the subject
        // IS the disclosing flow; the resource carries the same id
        // under the claims type, the claims and the purpose as its
        // members. The org's disclose policy (the always-trusted
        // registry) allows the action, and the flow's own id binds
        // the two sides.
        let subject_id = format!("headless-holder:{}", params.flow_id);
        // OpenID4VP 1.0 §5.2: the client identifier and its scheme name
        // the peer. The already-evaluated trust context rides with them so
        // the PDP can authorize this verifier, these claims, this purpose
        // and these transaction entries — not an anonymous synthetic flow.
        let mut verifier = serde_json::to_value(&params.verifier).map_err(|error| {
            HostError::Cannot(format!("the verifier does not serialize: {error}"))
        })?;
        if let Some(object) = verifier.as_object_mut() {
            object.insert(
                "client_id_scheme".to_owned(),
                serde_json::Value::String(params.verifier.client_id_scheme.name().to_owned()),
            );
        }
        let body = json!({
            "subject": {
                "type": "key",
                "id": subject_id,
                "verifier": verifier,
            },
            "resource": {
                "type": "claims",
                "id": subject_id,
                "verifier": verifier,
                "claims": params.requested_claims,
                "purpose": params.purpose,
                "transaction_data": params.transaction_data,
            },
            "action": { "name": "disclose" },
        });
        let endpoint = self
            .url
            .split('#')
            .next()
            .unwrap_or(&self.url)
            .trim_end_matches('/');
        let path = match self.url.split('#').nth(1) {
            Some(fragment) if !fragment.is_empty() => {
                format!("/{}", fragment.trim_start_matches('/'))
            }
            _ => "/v1/evaluate".to_owned(),
        };
        let mut request = self.client.post(format!("{endpoint}{path}")).json(&body);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let response = request
            .send()
            .await
            .map_err(|e| HostError::Cannot(format!("the consent policy is unreachable: {e}")))?;
        if !response.status().is_success() {
            return Err(HostError::Cannot(format!(
                "the consent policy answered {}: a non-200 is a refusal",
                response.status()
            )));
        }
        let decision: serde_json::Value = response.json().await.map_err(|e| {
            HostError::Cannot(format!("the consent policy's answer is unreadable: {e}"))
        })?;
        // The AuthZEN decision, in every form the PDPs answer it: the
        // boolean (go-trust's {decision: true} — the engine's own PDP
        // client reads exactly this, ports.rs's EvaluationResponse),
        // the string (the AuthZEN spec's {decision: "Permit"}), and
        // the nested ({decision: {decision: "allow"}} — the shape this
        // parser alone expected, the shape no PDP answers). The nested
        // read alone — the original — returned false for EVERY flat
        // answer: every consent in the acceptance round declined
        // silently, the PDP allowing on its own log while the holder
        // read it as a refusal (the fifth-cut finding, 2026-12-04:
        // the flow terminal {declined: true} with the PDP's log
        // reading 'trust decision: allow' — the root of the whole
        // consent arc's refusal).
        let allowed = decision
            .get("decision")
            .and_then(|d| match d {
                serde_json::Value::Bool(allowed) => Some(*allowed),
                serde_json::Value::String(text) => {
                    Some(text.eq_ignore_ascii_case("allow") || text.eq_ignore_ascii_case("permit"))
                }
                serde_json::Value::Object(_) => d
                    .get("decision")
                    .and_then(serde_json::Value::as_str)
                    .map(|text| {
                        text.eq_ignore_ascii_case("allow") || text.eq_ignore_ascii_case("permit")
                    }),
                _ => None,
            })
            .unwrap_or(false);
        Ok(ConsentResult { consented: allowed })
    }
}
