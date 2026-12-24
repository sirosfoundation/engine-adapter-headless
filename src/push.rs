// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The push-presentation path (NO BU3 scenario 2b, Annex 3's assertion
//! model): a wallet-initiated presentation with NO verifier request object.
//!
//! `/present` answers a verifier's OpenID4VP request (`request_uri`). Push is
//! the opposite direction the NO M2M flow asks for: the holder self-generates
//! the nonce, key-binds its stored credentials to (verifier audience, nonce),
//! and delivers the `vp_token` over the WMP group. The verifier accepts it
//! under its `caller_nonce` / CS-15 §5.6 assertion model — no request, no
//! browser, no human.
//!
//! Fail-closed throughout: an unconfigured or denying consent policy, a DCQL
//! query no credential satisfies, or any signing failure refuses the WHOLE
//! push — never a partial, empty, or unbound presentation.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::api::{bad_request, internal, Api, ApiError};
use crate::store::StoredRecord;

/// The SD-JWT VC format tag (OpenID4VP 1.0; the holder's sealed store).
const FORMAT_SD_JWT: &str = "dc+sd-jwt";

/// The push request body: the verifier to present to, an optional caller
/// nonce (self-generated when absent), and an optional DCQL query (defaults
/// to every SD-JWT credential the store holds).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushParams {
    /// The verifier's identifier — the presentation's audience (the KB-JWT
    /// `aud`), and the consent policy's verifier subject.
    pub verifier: String,
    /// Path A (Annex 3, synchronous direct): the verifier's
    /// `/verification/push` URL. When set, the holder POSTs the assertion
    /// straight there over TLS and returns the sealed receipt from the
    /// response — no WMP group, no `to`. When absent, the push goes over the
    /// joined WMP group to `to` instead.
    #[serde(default)]
    pub verifier_url: Option<String>,
    /// The WMP recipients — the participant identifiers the push is
    /// delivered to over the group (the verifier's WMP id; §5.1 requires each
    /// to name a session participant). Required for the WMP path (an empty
    /// list reaches no one); ignored when `verifier_url` is set.
    #[serde(default)]
    pub to: Vec<String>,
    /// The caller challenge that binds the presentation. A fresh value is
    /// generated when absent — the assertion model's own freshness, since
    /// there is no verifier request to carry a nonce.
    #[serde(default)]
    pub nonce: Option<String>,
    /// What to present. Absent: every SD-JWT credential in the store, each
    /// under a query id derived from its type.
    #[serde(default)]
    pub dcql_query: Option<DcqlQuery>,
}

/// The DCQL query (the subset the push needs): the credential queries by id.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcqlQuery {
    pub credentials: Vec<DcqlCredential>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcqlCredential {
    pub id: String,
    pub format: String,
    #[serde(default)]
    pub meta: DcqlMeta,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcqlMeta {
    /// The `vct` values an SD-JWT query matches.
    #[serde(default)]
    pub vct_values: Vec<String>,
    /// The doctype an mdoc query matches (unused here — mdoc push is not
    /// yet supported, in parity with the verifier's responder).
    #[serde(default)]
    pub doctype_value: String,
}

impl DcqlCredential {
    /// Does this query match a stored credential's `(format, type)`?
    pub fn matches(&self, format: &str, type_id: &str) -> bool {
        if self.format != format {
            return false;
        }
        match self.format.as_str() {
            FORMAT_SD_JWT => self.meta.vct_values.iter().any(|v| v == type_id),
            // mso_mdoc push requires a per-request DeviceAuth over the WMP
            // audience and nonce — not yet supported (verifier parity).
            _ => false,
        }
    }
}

/// The push's refusal — mapped to an [`ApiError`] at the route. Every
/// variant is a hard refusal; there is no partial-success path.
#[derive(Debug)]
pub enum PushError {
    /// A DCQL query id no stored credential satisfies.
    NoMatch(String),
    /// The consent policy denied, is unconfigured, or is unreachable.
    PolicyDenied(String),
    /// The holder has not joined a group, so there is nothing to push over.
    NotJoined,
    /// No recipients named: a push with an empty `to` reaches no one.
    NoRecipients,
    /// A build, sign, or transport failure.
    Internal(String),
}

impl From<PushError> for ApiError {
    fn from(err: PushError) -> ApiError {
        match err {
            PushError::NoMatch(id) => {
                bad_request(format!("no stored credential satisfies the DCQL query id {id:?}"))
            }
            PushError::PolicyDenied(why) => {
                bad_request(format!("the consent policy refused the push: {why}"))
            }
            PushError::NotJoined => {
                bad_request("the holder has not joined a group — call /join first".to_owned())
            }
            PushError::NoRecipients => bad_request(
                "the push needs at least one recipient in `to` (the verifier's WMP participant id)"
                    .to_owned(),
            ),
            PushError::Internal(why) => internal(why),
        }
    }
}

// ---------------------------------------------------------------------------
// Pure helpers (no I/O): the KB-JWT construction and the DCQL selection. These
// are unit-tested directly — the wire-critical sd_hash bytes especially.
// ---------------------------------------------------------------------------

/// The sd-part of a stored SD-JWT: the issuer-signed JWT and its disclosures
/// ending with exactly one `~` (the separator the KB-JWT follows). The
/// verifier's `split` (siros-verifier-core `src/sdjwt.rs`) hashes THIS prefix
/// — including the trailing `~` — for the KB's `sd_hash`, so the holder hashes
/// the identical bytes.
pub fn sd_part(credential: &str) -> String {
    let trimmed = credential.trim_end_matches('~');
    format!("{trimmed}~")
}

/// The KB-JWT's `sd_hash`: base64url(SHA-256(sd_part)) — the exact bytes the
/// verifier recomputes from the received presentation and compares.
pub fn sd_hash_b64u(sd_part: &str) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(sd_part.as_bytes());
    siros_codec::base64url::encode(digest.as_slice()).into_string()
}

/// The KB-JWT signing input `b64u(header).b64u(payload)` over
/// `(aud, nonce, iat, sd_hash)`. `alg` follows the holder key's own curve
/// (never hardcoded); `typ` is `kb+jwt`. Key order is irrelevant — the
/// verifier parses the payload, it does not re-serialize it.
pub fn kb_signing_input(alg: &str, audience: &str, nonce: &str, now: i64, sd_hash: &str) -> String {
    let header = json!({ "alg": alg, "typ": "kb+jwt" });
    let payload = json!({ "aud": audience, "nonce": nonce, "iat": now, "sd_hash": sd_hash });
    let h = siros_codec::base64url::encode(serde_json::to_vec(&header).unwrap_or_default().as_slice())
        .into_string();
    let p = siros_codec::base64url::encode(serde_json::to_vec(&payload).unwrap_or_default().as_slice())
        .into_string();
    format!("{h}.{p}")
}

/// Assemble the full presentation: the sd-part (ending in `~`) followed by the
/// KB-JWT (`signing_input` + `.` + base64url(signature)).
pub fn assemble_presentation(sd_part: &str, signing_input: &str, signature_b64u: &str) -> String {
    format!("{sd_part}{signing_input}.{signature_b64u}")
}

/// Select, for each DCQL query, the stored credentials that satisfy it.
/// Fail-closed: a query no credential matches refuses the WHOLE push (never a
/// partial or empty `vp_token`). Returns `(query_id, record index)` pairs.
pub fn select(records: &[StoredRecord], dcql: &DcqlQuery) -> Result<Vec<(String, usize)>, PushError> {
    let mut selected = Vec::new();
    for query in &dcql.credentials {
        let mut any = false;
        for (idx, record) in records.iter().enumerate() {
            if query.matches(&record.format, &record.credential_type) {
                selected.push((query.id.clone(), idx));
                any = true;
            }
        }
        if !any {
            return Err(PushError::NoMatch(query.id.clone()));
        }
    }
    Ok(selected)
}

/// Build a default DCQL query from the store: every distinct SD-JWT credential
/// type, each under a query id derived from it, so the embedded `dcql_query`
/// names the `vp_token` the same way the verifier will read it.
pub fn default_dcql(records: &[StoredRecord]) -> DcqlQuery {
    let mut credentials = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for record in records {
        if record.format != FORMAT_SD_JWT {
            continue;
        }
        if !seen.insert(record.credential_type.clone()) {
            continue;
        }
        credentials.push(DcqlCredential {
            id: query_id_for(&record.credential_type),
            format: FORMAT_SD_JWT.to_owned(),
            meta: DcqlMeta {
                vct_values: vec![record.credential_type.clone()],
                doctype_value: String::new(),
            },
        });
    }
    DcqlQuery { credentials }
}

/// A DCQL query id derived from a credential type: the last path/colon
/// segment, lowercased, with non-alphanumerics folded to `_`.
pub fn query_id_for(credential_type: &str) -> String {
    let tail = credential_type
        .rsplit(['/', ':'])
        .next()
        .unwrap_or(credential_type);
    let id: String = tail
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if id.is_empty() {
        "credential".to_owned()
    } else {
        id
    }
}

/// The domain the consent policy's `VerifierInfo` carries: the host of a
/// scheme-prefixed or URL client id, best-effort.
fn domain_of(client_id: &str) -> String {
    let after_scheme = client_id
        .rsplit_once(':')
        .map(|(_, rest)| rest)
        .unwrap_or(client_id);
    after_scheme
        .trim_start_matches("//")
        .split('/')
        .next()
        .unwrap_or("")
        .to_owned()
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Api {
    /// Build and push a wallet-initiated presentation over the joined WMP
    /// group. Fail-closed: the consent policy gates it before any signing,
    /// an unmatched DCQL query refuses the whole push, and a signing failure
    /// is a refusal — never a downgrade to an unbound presentation.
    pub(crate) async fn run_push(&self, params: PushParams) -> Result<Value, ApiError> {
        let flow_id = format!("headless-push-{}", crate::store::uuid_v4());

        // The DCQL query: the caller's, else every SD-JWT credential held.
        let records = self
            .store
            .list()
            .map_err(|e| PushError::Internal(format!("the store is unreadable: {e}")))?;
        let dcql = match params.dcql_query.clone() {
            Some(query) => query,
            None => default_dcql(&records),
        };
        if dcql.credentials.is_empty() {
            return Err(PushError::NoMatch("<no SD-JWT credential in the store>".to_owned()).into());
        }

        // The selection (fail-closed on any unmatched query), and the types
        // disclosed — the consent policy's resource context.
        let selected = select(&records, &dcql)?;
        let requested_claims: Vec<String> = {
            let mut types: Vec<String> = selected
                .iter()
                .map(|(_, idx)| records[*idx].credential_type.clone())
                .collect();
            types.sort();
            types.dedup();
            types
        };

        // The consent gate — BEFORE any signing (the design §5, fail-closed:
        // an unconfigured or unreachable PDP, or a denial, all refuse).
        let verifier_info = engine_ports::VerifierInfo {
            name: params.verifier.clone(),
            client_id: params.verifier.clone(),
            client_id_scheme: engine_ports::ClientIdScheme::infer(&params.verifier),
            domain: domain_of(&params.verifier),
            logo_uri: String::new(),
            trusted: false,
            framework: String::new(),
            reason: String::new(),
            trust_context: None,
            registration: None,
        };
        let decision = self
            .policy
            .decide_disclosure(&engine_ports::ConsentParams {
                flow_id: flow_id.clone(),
                verifier: verifier_info,
                purpose: "wallet-initiated push presentation (NO BU3 scenario 2b)".to_owned(),
                requested_claims,
                transaction_data: Vec::new(),
            })
            .await
            .map_err(|e| PushError::PolicyDenied(e.to_string()))?;
        if !decision.consented {
            return Err(PushError::PolicyDenied("the policy declined the disclosure".to_owned()).into());
        }

        // The nonce: the caller's, else a fresh self-generated one.
        let nonce = params
            .nonce
            .clone()
            .unwrap_or_else(crate::store::uuid_v4);
        let now = unix_now();

        // Build the vp_token: each selected credential key-bound to
        // (verifier audience, nonce) via the WSCD. A signing failure refuses.
        let mut vp_token: Map<String, Value> = Map::new();
        for (query_id, idx) in &selected {
            let record = &records[*idx];
            let sdp = sd_part(&record.credential);
            let sd_hash = sd_hash_b64u(&sdp);
            let alg = self
                .wscd
                .key_algorithm(&record.binding_kid)
                .await
                .map_err(|e| PushError::Internal(format!("the binding key's algorithm: {e}")))?;
            let signing_input = kb_signing_input(alg.as_str(), &params.verifier, &nonce, now, &sd_hash);
            let signature = self
                .wscd
                .sign(&record.binding_kid, signing_input.as_bytes())
                .await
                .map_err(|e| PushError::Internal(format!("the KB-JWT signature refused: {e}")))?;
            let signature_b64u = siros_codec::base64url::encode(signature.as_slice()).into_string();
            let presentation = assemble_presentation(&sdp, &signing_input, &signature_b64u);
            vp_token
                .entry(query_id.clone())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .expect("the vp_token entry is an array")
                .push(Value::String(presentation));
        }

        // The pushed assertion: the vp_token plus the context the verifier
        // needs to verify it under the assertion model (audience, nonce, and
        // the dcql_query the vp_token is keyed by).
        let assertion = json!({
            "type": "oid4vp.push",
            "audience": params.verifier,
            "nonce": nonce,
            "dcql_query": dcql,
            "vp_token": vp_token,
        });
        let text = serde_json::to_string(&assertion)
            .map_err(|e| PushError::Internal(format!("the assertion does not serialize: {e}")))?;

        // Transport. Path A (Annex 3): POST straight to the verifier's
        // synchronous /verification/push and return its sealed receipt.
        if let Some(url) = params.verifier_url.as_deref() {
            let receipt = self.post_direct(url, &text).await?;
            return Ok(json!({
                "flow_id": flow_id,
                "pushed": true,
                "via": "https",
                "verifier_url": url,
                "audience": params.verifier,
                "nonce": nonce,
                "credentials": vp_token.len(),
                "receipt": receipt,
            }));
        }

        // The WMP path: §5.1 requires named recipients, and the holder must
        // have joined — both fail-closed.
        if params.to.is_empty() {
            return Err(PushError::NoRecipients.into());
        }
        let joined = self
            .joined
            .lock()
            .await
            .clone()
            .ok_or(PushError::NotJoined)?;
        let backend = joined
            .get("backend")
            .and_then(Value::as_str)
            .ok_or_else(|| PushError::Internal("the joined state carries no backend url".to_owned()))?
            .to_owned();
        let session_id = joined
            .get("session")
            .and_then(|s| s.get("wmp"))
            .and_then(|w| w.get("session_id"))
            .and_then(Value::as_str)
            .ok_or_else(|| PushError::Internal("the joined session carries no session_id".to_owned()))?
            .to_owned();
        self.deliver_push(&backend, &session_id, &params.to, &text).await?;

        Ok(json!({
            "flow_id": flow_id,
            "pushed": true,
            "via": "wmp",
            "audience": params.verifier,
            "nonce": nonce,
            "credentials": vp_token.len(),
            "to": params.to,
        }))
    }

    /// POST the pushed assertion straight to the verifier's synchronous
    /// `/verification/push` endpoint (Annex 3's TLS API-profile) and return the
    /// sealed receipt it answers with.
    async fn post_direct(&self, url: &str, text: &str) -> Result<Value, PushError> {
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .build()
            .map_err(|e| PushError::Internal(format!("the push client does not build: {e}")))?;
        let response = client
            .post(url)
            .header("content-type", "application/oid4vp-push+json")
            .body(text.to_owned())
            .send()
            .await
            .map_err(|e| PushError::Internal(format!("the push POST failed: {e}")))?;
        let status = response.status();
        let body: Value = response
            .json()
            .await
            .map_err(|e| PushError::Internal(format!("the verifier's answer is unreadable: {e}")))?;
        if !status.is_success() {
            return Err(PushError::Internal(format!(
                "the verifier answered {status}: {body}"
            )));
        }
        Ok(body)
    }

    /// Deliver the pushed assertion to the named recipients
    /// (`wmp.message.deliver`, content-type `application/oid4vp-push+json`).
    async fn deliver_push(
        &self,
        backend: &str,
        session_id: &str,
        to: &[String],
        text: &str,
    ) -> Result<(), PushError> {
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .build()
            .map_err(|e| PushError::Internal(format!("the push client does not build: {e}")))?;
        let mut request = client.post(backend).json(&json!({
            "jsonrpc": "2.0",
            "method": "wmp.message.deliver",
            "params": {
                "wmp": {
                    "version": wmp_core::version::VERSION,
                    "sender": self.participant_id,
                    "session_id": session_id,
                },
                "to": to,
                "content_type": "application/oid4vp-push+json",
                "body": { "text": text },
            },
        }));
        if let Some(token) = &self.relay_token {
            request = request.bearer_auth(token);
        }
        let response = request
            .send()
            .await
            .map_err(|e| PushError::Internal(format!("the push deliver send: {e}")))?;
        if !response.status().is_success() {
            return Err(PushError::Internal(format!(
                "the push deliver answered {}",
                response.status()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(format: &str, credential_type: &str, credential: &str) -> StoredRecord {
        StoredRecord {
            id: "id".to_owned(),
            format: format.to_owned(),
            credential: credential.to_owned(),
            credential_type: credential_type.to_owned(),
            display_name: None,
            binding_kid: "kid".to_owned(),
            stored_at: 0,
        }
    }

    #[test]
    fn sd_part_ends_with_one_tilde_regardless_of_input() {
        // No trailing ~ -> one is appended.
        assert_eq!(sd_part("jwt~d1~d2"), "jwt~d1~d2~");
        // Already one trailing ~ -> unchanged.
        assert_eq!(sd_part("jwt~d1~d2~"), "jwt~d1~d2~");
        // Several trailing ~ (defensive) -> collapsed to one.
        assert_eq!(sd_part("jwt~d1~d2~~~"), "jwt~d1~d2~");
        // A bare JWT with no disclosures still gets its separator.
        assert_eq!(sd_part("jwt"), "jwt~");
    }

    #[test]
    fn sd_hash_is_sha256_over_the_sd_part_including_the_trailing_tilde() {
        // The byte-exact convention the verifier's split() hashes: the prefix
        // up to AND INCLUDING the final ~ before the KB.
        use sha2::Digest as _;
        let sdp = sd_part("jwt~d1~");
        let expected =
            siros_codec::base64url::encode(sha2::Sha256::digest(b"jwt~d1~").as_slice()).into_string();
        assert_eq!(sd_hash_b64u(&sdp), expected);
    }

    #[test]
    fn kb_signing_input_is_two_base64url_segments_over_the_claims() {
        let input = kb_signing_input("ES256", "verifier", "nonce-1", 1_700_000_000, "sdh");
        let parts: Vec<&str> = input.split('.').collect();
        assert_eq!(parts.len(), 2, "header.payload, no signature yet");
        let header =
            siros_codec::base64url::decode(parts[0]).expect("header decodes as base64url");
        let header: Value = serde_json::from_slice(&header).expect("header is JSON");
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["typ"], "kb+jwt");
        let payload =
            siros_codec::base64url::decode(parts[1]).expect("payload decodes as base64url");
        let payload: Value = serde_json::from_slice(&payload).expect("payload is JSON");
        assert_eq!(payload["aud"], "verifier");
        assert_eq!(payload["nonce"], "nonce-1");
        assert_eq!(payload["iat"], 1_700_000_000);
        assert_eq!(payload["sd_hash"], "sdh");
    }

    #[test]
    fn assembled_presentation_has_the_kb_after_the_sd_parts_tilde() {
        let sdp = sd_part("jwt~d1~");
        let out = assemble_presentation(&sdp, "H.P", "SIG");
        assert_eq!(out, "jwt~d1~H.P.SIG");
        // The verifier's split() recovers the sd_hash input as the prefix up
        // to the last ~: exactly our sd_part.
        let last = out.rsplit('~').next().unwrap();
        let prefix = &out[..out.len() - last.len()];
        assert_eq!(prefix, sdp);
    }

    #[test]
    fn select_is_fail_closed_on_an_unmatched_query() {
        let records = vec![record(FORMAT_SD_JWT, "eu.europa.ec.eudi.ebwoid.1", "jwt~d~")];
        let dcql = DcqlQuery {
            credentials: vec![DcqlCredential {
                id: "pid".to_owned(),
                format: FORMAT_SD_JWT.to_owned(),
                meta: DcqlMeta {
                    vct_values: vec!["eu.europa.ec.eudi.pid.1".to_owned()],
                    doctype_value: String::new(),
                },
            }],
        };
        assert!(matches!(select(&records, &dcql), Err(PushError::NoMatch(id)) if id == "pid"));
    }

    #[test]
    fn select_matches_by_format_and_vct() {
        let records = vec![
            record(FORMAT_SD_JWT, "ebwoid", "ebw~d~"),
            record("mso_mdoc", "org.iso.mdl", "<mdoc>"),
            record(FORMAT_SD_JWT, "auth", "auth~d~"),
        ];
        let dcql = DcqlQuery {
            credentials: vec![
                DcqlCredential {
                    id: "ebwoid".to_owned(),
                    format: FORMAT_SD_JWT.to_owned(),
                    meta: DcqlMeta { vct_values: vec!["ebwoid".to_owned()], doctype_value: String::new() },
                },
                DcqlCredential {
                    id: "auth".to_owned(),
                    format: FORMAT_SD_JWT.to_owned(),
                    meta: DcqlMeta { vct_values: vec!["auth".to_owned()], doctype_value: String::new() },
                },
            ],
        };
        let selected = select(&records, &dcql).expect("both match");
        assert_eq!(selected, vec![("ebwoid".to_owned(), 0), ("auth".to_owned(), 2)]);
    }

    #[test]
    fn default_dcql_covers_every_distinct_sd_jwt_type_only() {
        let records = vec![
            record(FORMAT_SD_JWT, "ebwoid", "a~"),
            record(FORMAT_SD_JWT, "ebwoid", "b~"), // duplicate type
            record("mso_mdoc", "org.iso.mdl", "<mdoc>"), // skipped (not sd-jwt)
            record(FORMAT_SD_JWT, "auth", "c~"),
        ];
        let dcql = default_dcql(&records);
        let ids: Vec<&str> = dcql.credentials.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["ebwoid", "auth"]);
        assert!(dcql.credentials.iter().all(|c| c.format == FORMAT_SD_JWT));
    }

    #[test]
    fn query_id_takes_the_last_segment_and_sanitizes() {
        // Reverse-DNS vct: no '/' or ':' to split on, so the whole type is
        // sanitized (dots to '_'). Splitting on '.' is deliberately avoided —
        // it would collide distinct types that share a last segment (pid.1,
        // ebwoid.1 -> "1").
        assert_eq!(
            query_id_for("eu.europa.ec.eudi.ebwoid.1"),
            "eu_europa_ec_eudi_ebwoid_1"
        );
        assert_eq!(query_id_for("https://example.test/vct/EBWOID"), "ebwoid");
        assert_eq!(query_id_for("ebwoid"), "ebwoid");
        assert_eq!(query_id_for(""), "credential");
    }

    #[test]
    fn domain_of_strips_scheme_and_path() {
        assert_eq!(domain_of("x509_san_dns:verifier.example.test"), "verifier.example.test");
        assert_eq!(domain_of("https://verifier.example.test/cb"), "verifier.example.test");
        assert_eq!(domain_of("bare"), "bare");
    }
}
