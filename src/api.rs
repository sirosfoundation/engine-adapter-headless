// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The headless holder's admin and presenter API — the acceptance round's
//! drive surface (the relay's three calls: join, store-load, present).

use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};

use engine_adapter_server::EngineServer;
use wmp_core::context::RequestContext;
use wmp_core::invitation::parse_invitation_uri;
use wmp_core::methods::{FlowStartParams, SessionCreateParams};
use wmp_core::mls::MlsProvider as _;
use wmp_core::principal::Principal;
use wmp_core::session::{Session, SessionStore};
use wmp_core::types::Metadata;
use wmp_core::version::VERSION;
use wmp_mls::OpenMlsProvider;

use crate::admin_auth::{AdminAuth, AdminScope};
use crate::policy::ConsentPolicy;
use crate::store::{SealedStore, StoredRecord};
use crate::wscd::Wscd;

/// The handlers' refusal shape: a real status (a 200 text body is
/// indistinguishable from success to an orchestrator driving this API),
/// with the refusal's text.
pub(crate) type ApiError = (axum::http::StatusCode, String);

pub(crate) fn internal(text: String) -> ApiError {
    (axum::http::StatusCode::INTERNAL_SERVER_ERROR, text)
}

/// The shared state the routes see.
#[derive(Clone)]
pub struct Api {
    pub auth: Arc<AdminAuth>,
    pub server: Arc<EngineServer>,
    pub store: Arc<SealedStore>,
    pub wscd: Arc<Wscd>,
    /// The consent policy (go-trust `/v1/evaluate`), fail-closed: the
    /// push path gates every wallet-initiated presentation through it, the
    /// same policy the engine's consent ask rides for `/present`.
    pub policy: Arc<ConsentPolicy>,
    /// The relay the WMP client joins (the invite's own backend wins):
    /// the full endpoint URL, as the invitation's relay field names its
    /// own (wmp-invitation 2.2) — no path is appended to either.
    pub relay_url: String,
    /// The participant id this holder presents as (ebcore:iso6523:…).
    pub participant_id: String,
    /// The holder's own MLS provider (OpenMLS, wmp-mls spec §4): one
    /// provider = one keystore, holding every group this holder belongs to.
    /// The `/mls/*` routes drive it, and `/wmp/send`/`/wmp/poll` use it to
    /// seal/open message content so the relay carries only ciphertext.
    pub mls: Arc<OpenMlsProvider>,
    /// The holder's active MLS group id, bound by the last `/mls/group/create`
    /// or `/mls/group/join`. `/wmp/send` with `"mls": {}` (no explicit
    /// `group_id`) seals to this group, so a conversation need only form the
    /// group once.
    pub mls_group: Arc<tokio::sync::Mutex<Option<String>>>,
    /// The WSCD key id the holder signs sealed content with (spec §4's
    /// content signature), minted lazily on the first sealed send and reused.
    /// A key-based (JWK) identity assertion for now; swap to `x5c` once the
    /// holder is provisioned with an x509 credential — the surrounding code
    /// does not change.
    pub mls_sign_kid: Arc<tokio::sync::Mutex<Option<String>>>,
    /// Plaintext of sealed messages already opened once, keyed by
    /// `wmp_message_id`. MLS drops a message's decryption key after the first
    /// open (forward secrecy), so a re-poll of the same message can no longer
    /// decrypt it; this cache lets the reader return the earlier plaintext
    /// instead of surfacing a spurious decrypt error.
    pub mls_plaintext: Arc<std::sync::Mutex<std::collections::HashMap<String, serde_json::Value>>>,
    /// The MLS group this holder created and coordinates (spec §3). Set by
    /// `/mls/group/create`; `None` on a holder that only joins. When set, this
    /// holder is the group's sole adder: it answers `wmp.mls.keypackage`
    /// announces over the relay by adding the announcer and broadcasting the
    /// resulting `wmp.mls.group.add`, so group formation needs no manual ferry.
    pub mls_owned_group: Arc<tokio::sync::Mutex<Option<String>>>,
    /// Participants this holder (as coordinator) has already added, so a
    /// repeated KeyPackage announce does not add the same member twice.
    pub mls_added: Arc<tokio::sync::Mutex<std::collections::HashSet<String>>>,
    /// Whether this holder has already announced its KeyPackage to the group
    /// in the auto-distribution loop (one proactive announce per joined group).
    pub mls_announced: Arc<tokio::sync::Mutex<bool>>,
    /// The relay's engine bearer, when its /wmp requires one.
    pub relay_token: Option<String>,
    /// The join's result, surfaced by /status.
    pub joined: Arc<tokio::sync::Mutex<Option<serde_json::Value>>>,
    /// The internal engine session the admin API's flows run under: the
    /// flow-start capability gate reads the negotiated `flows` from the
    /// request context's session (WMP core §10.3: with no session
    /// resolvable, nothing counts as negotiated and the start fails
    /// closed), and the flow's events — the progress, the completion
    /// carrying OpenID4VP §14.2's `redirect_uri` + `response_code` — land
    /// in the engine's outbox under the session, where the events route
    /// reads them back. Created lazily by the first present (and
    /// re-created after the session store sweeps an expired one).
    pub session_id: Arc<tokio::sync::Mutex<Option<String>>>,
}

type AuthLayer = (Arc<AdminAuth>, AdminScope);

async fn authorize(
    State((auth, scope)): State<AuthLayer>,
    request: Request,
    next: Next,
) -> Response {
    match auth.authorize(request.headers(), scope) {
        Ok(()) => next.run(request).await,
        Err(status) => (status, "the admin request is not authorized").into_response(),
    }
}

pub fn router(api: Api) -> Router {
    let read =
        axum::middleware::from_fn_with_state((api.auth.clone(), AdminScope::Read), authorize);
    let write =
        axum::middleware::from_fn_with_state((api.auth.clone(), AdminScope::Write), authorize);
    let sign_auth =
        axum::middleware::from_fn_with_state((api.auth.clone(), AdminScope::Sign), authorize);
    let join_auth =
        axum::middleware::from_fn_with_state((api.auth.clone(), AdminScope::Join), authorize);
    let present_auth =
        axum::middleware::from_fn_with_state((api.auth.clone(), AdminScope::Present), authorize);
    let send_auth =
        axum::middleware::from_fn_with_state((api.auth.clone(), AdminScope::Send), authorize);
    let recv_auth =
        axum::middleware::from_fn_with_state((api.auth.clone(), AdminScope::Recv), authorize);
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/status", get(status).layer(read.clone()))
        .route(
            "/keys/generate",
            post(generate_key).layer(sign_auth.clone()),
        )
        .route("/keys/sign", post(sign).layer(sign_auth))
        .route(
            "/store/credentials",
            get(list_credentials)
                .layer(read.clone())
                .post(put_credential)
                .layer(write.clone()),
        )
        .route("/join", post(join).layer(join_auth))
        .route("/issue", post(issue).layer(write.clone()))
        .route("/present", post(present).layer(present_auth.clone()))
        .route("/present/push", post(present_push).layer(present_auth))
        .route("/flows/{flow_id}/events", get(flow_events).layer(read))
        .route("/wmp/send", post(wmp_send).layer(send_auth))
        .route("/wmp/poll", get(wmp_poll).layer(recv_auth))
        .route("/mls/keypackage", post(mls_keypackage).layer(write.clone()))
        .route("/mls/group/create", post(mls_group_create).layer(write.clone()))
        .route("/mls/group/add", post(mls_group_add).layer(write.clone()))
        .route("/mls/group/join", post(mls_group_join).layer(write.clone()))
        .route("/mls/group/commit", post(mls_group_commit).layer(write))
        .with_state(api)
}

async fn status(State(api): State<Api>) -> Json<serde_json::Value> {
    let joined = api.joined.lock().await.clone();
    let session_id = api.session_id.lock().await.clone();
    Json(json!({
        "participant_id": api.participant_id,
        "relay": api.relay_url,
        "joined": joined,
        "session_id": session_id,
    }))
}

async fn generate_key(State(api): State<Api>) -> Result<Json<serde_json::Value>, ApiError> {
    let (kid, jwk) = api
        .wscd
        .generate_key(siros_wscd_manager::Algorithm::ES256)
        .await
        .map_err(|e| internal(e.to_string()))?;
    Ok(Json(json!({
        "kid": kid,
        "jwk": jwk,
        "note": "the credential issuance must bind cnf to THIS public JWK (kid names the WSCD-held key)",
    })))
}

/// The signing surface: the raw signature, in the key's own algorithm, over
/// the given bytes with the named WSCD-held key (the keys never leave the
/// plugin — the custodian's contract is signatures and public keys out).
/// The response's `alg` names that algorithm. The external
/// orchestration's OID4VCI client assembles the OpenID4VCI 1.0 §7.5.1
/// proof JWT itself — the header naming the key, the issuer-bound payload
/// — and needs exactly this one custodian operation: the signature over
/// the TBS (`<b64url(header)>.<b64url(payload)>`). General by design:
/// any external signing need rides it; the holder's own flows sign
/// through the engine's Host port instead (the machine-grant issuance,
/// when it lands, signs there).
#[derive(Deserialize)]
struct Sign {
    kid: String,
    /// The bytes to sign, base64url (unpadded, the JWS convention): for
    /// a JWT proof, the `header.payload` ASCII.
    data: String,
}

async fn sign(
    State(api): State<Api>,
    Json(body): Json<Sign>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let data = siros_codec::base64url::decode(&body.data).map_err(|e| {
        (
            axum::http::StatusCode::BAD_REQUEST,
            format!("the data does not decode as base64url: {e}"),
        )
    })?;
    let algorithm = api
        .wscd
        .key_algorithm(&body.kid)
        .await
        .map_err(|e| internal(format!("the sign failed: {e}")))?;
    let signature = api
        .wscd
        .sign(&body.kid, &data)
        .await
        .map_err(|e| internal(format!("the sign failed: {e}")))?;
    Ok(Json(json!({
        "kid": body.kid,
        "alg": algorithm.as_str(),
        "signature": siros_codec::base64url::encode(&signature).into_string(),
    })))
}

async fn list_credentials(State(api): State<Api>) -> Result<Json<serde_json::Value>, ApiError> {
    let records = api.store.list().map_err(|e| internal(e.to_string()))?;
    Ok(Json(
        serde_json::to_value(records).map_err(|e| internal(e.to_string()))?,
    ))
}

/// The store-load call: the credential + its binding key id into the
/// sealed store. The issuance bound `cnf` to the /keys/generate JWK; the
/// `binding_kid` names the same key.
#[derive(Deserialize)]
struct PutCredential {
    format: String,
    credential: String,
    credential_type: String,
    #[serde(default)]
    display_name: Option<String>,
    binding_kid: String,
}

async fn put_credential(
    State(api): State<Api>,
    Json(body): Json<PutCredential>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record = api
        .store
        .put(StoredRecord {
            id: String::new(),
            format: body.format,
            credential: body.credential,
            credential_type: body.credential_type,
            display_name: body.display_name,
            binding_kid: body.binding_kid,
            stored_at: 0,
        })
        .map_err(|e| internal(e.to_string()))?;
    Ok(Json(
        serde_json::to_value(record).map_err(|e| internal(e.to_string()))?,
    ))
}

const MAX_JOIN_RESPONSE_BYTES: usize = 256 * 1024;

pub(crate) fn bad_request(text: String) -> ApiError {
    (axum::http::StatusCode::BAD_REQUEST, text)
}

fn same_origin(left: &reqwest::Url, right: &reqwest::Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

struct ValidatedRelay {
    url: reqwest::Url,
    host: String,
    addresses: Vec<std::net::SocketAddr>,
}

fn is_public_address(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_broadcast()
                && !ip.is_documentation()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && a != 0
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 198 && (18..=19).contains(&b))
                && !(a == 192 && b == 0)
                && a < 224
        }
        std::net::IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_public_address(std::net::IpAddr::V4(mapped));
            }
            let [a, b, _, _, _, _, _, _] = ip.segments();
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
                && !(a == 0x2001 && b == 0x0db8)
        }
    }
}

/// Parses and pins a relay destination before any request is built. The
/// configured origin is the sole relay-token audience; an invitation that
/// selects another origin is refused rather than forwarding that credential.
async fn validated_relay(api: &Api, invitation_relay: &str) -> Result<ValidatedRelay, ApiError> {
    let configured = reqwest::Url::parse(&api.relay_url)
        .map_err(|error| bad_request(format!("the configured relay is invalid: {error}")))?;
    let backend = if invitation_relay.is_empty() {
        configured.clone()
    } else {
        reqwest::Url::parse(invitation_relay)
            .map_err(|error| bad_request(format!("the invitation relay is invalid: {error}")))?
    };
    if !same_origin(&configured, &backend) {
        return Err(bad_request(
            "the invitation relay is outside the configured relay-token audience".to_owned(),
        ));
    }
    if backend.scheme() != "https" || !backend.username().is_empty() || backend.password().is_some()
    {
        return Err(bad_request(
            "the relay must be HTTPS without userinfo".to_owned(),
        ));
    }
    let host = backend
        .host_str()
        .ok_or_else(|| bad_request("the relay has no host".to_owned()))?
        .to_owned();
    let port = backend
        .port_or_known_default()
        .ok_or_else(|| bad_request("the relay has no port".to_owned()))?;
    let addresses = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        vec![std::net::SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|error| bad_request(format!("the relay does not resolve: {error}")))?
            .collect::<Vec<_>>()
    };
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|address| !is_public_address(address.ip()))
    {
        return Err(bad_request(
            "the relay resolves to a loopback, private, link-local, or other non-public address"
                .to_owned(),
        ));
    }
    Ok(ValidatedRelay {
        url: backend,
        host,
        addresses,
    })
}

/// The join surface: consume the relay's invitation (the `wmp://invite`
/// URI), creating the session on the minting backend — the group this
/// holder presents into.
#[derive(Deserialize)]
struct Join {
    invitation_uri: String,
}

async fn join(
    State(api): State<Api>,
    Json(body): Json<Join>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let invitation = parse_invitation_uri(&body.invitation_uri)
        .map_err(|e| internal(format!("the invitation does not parse: {e}")))?;
    // wmp-invitation 2.2 names the full endpoint. Its origin must remain
    // inside the configured relay-token audience, and its resolved addresses
    // are pinned after the public-address policy succeeds.
    let backend = validated_relay(&api, &invitation.relay).await?;
    // The join's create, in the shape the engine's negotiation contract
    // accepts (the round's live finding, 2026-12-04: the bare default
    // answered -32602 — the empty `wmp.version` is not a MAJOR.MINOR
    // the engine can negotiate, and the create carries no capability
    // the session's flows would ride). The proven reference: the
    // relay's own joiner — the version, the participant, the flows
    // capability (the holder presents through the session), the tls
    // security mode.
    let params = SessionCreateParams {
        wmp: Metadata {
            version: wmp_core::version::VERSION.to_string(),
            sender: api.participant_id.clone(),
            ..Metadata::default()
        },
        participants: vec![api.participant_id.clone()],
        capabilities_offered: Some(
            serde_json::from_value(json!({ "flows": {} }))
                .map_err(|e| internal(format!("the capability offer does not parse: {e}")))?,
        ),
        security: wmp_core::types::SecurityMode {
            mode: "tls".to_owned(),
            ..wmp_core::types::SecurityMode::default()
        },
        invitation_nonce: invitation.nonce.clone(),
        ..SessionCreateParams::default()
    };
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .resolve_to_addrs(&backend.host, &backend.addresses)
        .build()
        .map_err(|error| internal(format!("the join client does not build: {error}")))?;
    let mut request = client.post(backend.url.clone()).json(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "wmp.session.create",
        "params": params,
    }));
    // validated_relay proved the destination origin is exactly the
    // configured token audience. A different invitation origin never gets
    // this header because it is refused before request construction.
    if let Some(token) = &api.relay_token {
        request = request.bearer_auth(token);
    }
    let mut response = request
        .send()
        .await
        .map_err(|e| internal(format!("the join's session.create failed: {e}")))?;
    let status = response.status();
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| internal(format!("the join answer is unreadable: {e}")))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_JOIN_RESPONSE_BYTES {
            return Err(internal("the join answer exceeds 256 KiB".to_owned()));
        }
        bytes.extend_from_slice(&chunk);
    }
    let body: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| internal(format!("the join answer is unreadable: {e}")))?;
    if !status.is_success() {
        return Err(internal(format!("the join answered {status}: {body}")));
    }
    // The group the holder joined is addressed on the relay by the invite's
    // session id (the creator's/group session), NOT the holder's own member
    // session. Every delivery into the group must target it as `to`, so it is
    // captured here from the invitation and surfaced in the joined state.
    let answer = json!({
        "backend": backend.url.as_str(),
        "group_id": invitation.session_id,
        "session": body.get("result").cloned().unwrap_or(body.clone()),
    });
    *api.joined.lock().await = Some(answer.clone());
    Ok(Json(answer))
}

/// The present surface: start the engine's oid4vp flow against the
/// armed authorization request — the holder presents autonomously (the
/// match, the policy consent, the KB-JWT from the WSCD), and the
/// vp_token lands at the verifier's direct_post endpoint.
#[derive(Deserialize)]
struct Present {
    request_uri: String,
}

/// The issuance surface's body: a credential offer to redeem. `credential_offer`
/// is the `openid-credential-offer://…` deep link the issuer minted (the
/// `credential_offer_url`), by value or by `credential_offer_uri` reference —
/// the engine's `oid4vci` offer resolver accepts both.
#[derive(Deserialize)]
struct Issue {
    credential_offer: String,
}

impl Api {
    /// The internal engine session, (re)created on demand. The create is
    /// the full contract path — version negotiation, capability
    /// negotiation, the create hooks, the store — driven in-process
    /// through the peer's own entry (`handle_request_sync`, the same one
    /// the conformance harness uses), never a hand-rolled session record.
    async fn engine_session(&self) -> Result<Session, ApiError> {
        // The cached id first: the common path is one store read. A store
        // that cannot answer falls through to a fresh create, which the
        // same store answers loudly.
        if let Some(id) = self.session_id.lock().await.clone() {
            if let Ok(Some(session)) = SessionStore::get(&*self.server.store, &id) {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or_default();
                if !session.is_expired(now) {
                    return Ok(session);
                }
            }
        }
        let principal = Principal::new(self.participant_id.clone(), "headless")
            .in_mode(self.server.config.principal_mode);
        let ctx = RequestContext {
            principal: Some(principal),
            sender: self.participant_id.clone(),
            ..RequestContext::default()
        };
        let body = json!({
            "jsonrpc": "2.0",
            "id": "headless-session",
            "method": "wmp.session.create",
            "params": SessionCreateParams {
                wmp: Metadata {
                    version: VERSION.to_string(),
                    sender: self.participant_id.clone(),
                    ..Metadata::default()
                },
                participants: vec![self.participant_id.clone()],
                capabilities_offered: Some(
                    serde_json::from_value(json!({ "flows": {} }))
                        .map_err(|e| internal(format!("the capability offer does not parse: {e}")))?,
                ),
                ..SessionCreateParams::default()
            },
        });
        let bytes = serde_json::to_vec(&body).map_err(|e| internal(e.to_string()))?;
        let response = self
            .server
            .peer
            .handle_request_sync(&ctx, &bytes)
            .map_err(|e| internal(format!("the internal session create failed: {e}")))?
            .ok_or_else(|| {
                internal("the internal session create answered no response".to_owned())
            })?;
        let value: serde_json::Value =
            serde_json::from_slice(&response).map_err(|e| internal(e.to_string()))?;
        if let Some(err) = value.get("error") {
            return Err(internal(format!(
                "the internal session create answered an error: {err}"
            )));
        }
        let id = value
            .pointer("/result/wmp/session_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                internal("the internal session create carried no session id".to_owned())
            })?
            .to_owned();
        *self.session_id.lock().await = Some(id.clone());
        // A record the store cannot read back — absent or unreadable — is
        // the create's own failure: both answer the internal error, never
        // a half-created session.
        SessionStore::get(&*self.server.store, &id)
            .ok()
            .flatten()
            .ok_or_else(|| internal("the internal session did not persist".to_owned()))
    }
}

async fn present(
    State(api): State<Api>,
    Json(body): Json<Present>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(api.run_present(&body.request_uri).await?))
}

/// The push-presentation surface: a wallet-initiated presentation with NO
/// verifier request object — the holder builds the VP from its stored
/// credentials, binds it to (verifier audience, self-generated nonce), and
/// delivers it over the WMP group (the NO BU3 2b assertion model).
async fn present_push(
    State(api): State<Api>,
    Json(body): Json<crate::push::PushParams>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(api.run_push(body).await?))
}

/// The issuance surface: redeem a credential offer autonomously (the
/// pre-authorized token exchange, the WSCD-bound proof, the issued credential
/// into the sealed store) — the in-process `oid4vci` twin of `/present`.
async fn issue(
    State(api): State<Api>,
    Json(body): Json<Issue>,
) -> Result<Json<serde_json::Value>, ApiError> {
    Ok(Json(api.run_issue(&body.credential_offer).await?))
}

impl Api {
    /// Start the engine's oid4vp flow against `request_uri` and present
    /// autonomously — the match, the policy consent, the KB-JWT from the
    /// WSCD, the vp_token to the verifier's direct_post endpoint. Shared by
    /// the `/present` route and the auto-present responder.
    pub(crate) async fn run_present(
        &self,
        request_uri: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let flow_id = format!("headless-{}", crate::store::uuid_v4());
        let params = FlowStartParams {
            wmp: Metadata::default(),
            flow_type: "oid4vp".to_owned(),
            flow_id: flow_id.clone(),
            params: Some(
                serde_json::value::RawValue::from_string(
                    json!({ "request_uri": request_uri }).to_string(),
                )
                .map_err(|e| internal(e.to_string()))?,
            ),
            timeout: None,
        };
        // WMP core §10.3: the flow type's capability must be negotiated on
        // the session the start names — with no session resolvable, nothing
        // counts as negotiated and the start fails closed. The internal
        // session carries the negotiated `flows`; the flow's events land in
        // the engine's outbox under the same session, where the events
        // route reads them back.
        let session = self.engine_session().await?;
        let ctx = RequestContext {
            principal: Some(
                Principal::new(self.participant_id.clone(), "headless")
                    .in_mode(self.server.config.principal_mode),
            ),
            session: Some(session),
            sender: self.participant_id.clone(),
            ..RequestContext::default()
        };
        let result = self
            .server
            .runtime
            .start_flow(&ctx, &params)
            .await
            .map_err(|e| {
                internal(format!(
                    "the presentation flow refused to start (flow {flow_id}): {e}"
                ))
            })?;
        Ok(json!({
            "flow_id": flow_id,
            "started": serde_json::to_value(&result).unwrap_or(json!({})),
        }))
    }

    /// Start the engine's oid4vci flow against a credential offer and receive
    /// autonomously — the pre-authorized token exchange, the WSCD-bound proof,
    /// the issued credential into the sealed store. The in-process issuance
    /// twin of [`Api::run_present`]: the offer is handed to the engine's
    /// `oid4vci` offer resolver (`credential_offer` by value or
    /// `credential_offer_uri` by reference), and the issuance binds `cnf` to a
    /// freshly minted WSCD key. The issued credential is read from the flow's
    /// completion event and persisted to the sealed store bound to that key, so
    /// it is immediately usable by `/present/push`; the response carries the
    /// `binding_kid` and the `stored` records.
    pub(crate) async fn run_issue(
        &self,
        credential_offer: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let flow_id = format!("headless-{}", crate::store::uuid_v4());
        // Mint the WSCD key the issued credential binds `cnf` to, and name it to
        // the flow as `reissuance_kid` — the proof's signing-key id the engine
        // hands the host (`credential.rs` `SigningKeyParams.key_id`). The host's
        // `request_signing_key` then resolves THIS held key instead of an empty
        // kid ("the named key is not held"), and the credential is bound to it.
        // `reissuance_kid` only names the proof key; it does NOT trigger a
        // renewal (that is `refresh_token`).
        let (binding_kid, _jwk) = self
            .wscd
            .generate_key(siros_wscd_manager::Algorithm::ES256)
            .await
            .map_err(|e| internal(e.to_string()))?;
        let params = FlowStartParams {
            wmp: Metadata::default(),
            flow_type: "oid4vci".to_owned(),
            flow_id: flow_id.clone(),
            params: Some(
                serde_json::value::RawValue::from_string(
                    json!({
                        "credential_offer": credential_offer,
                        "reissuance_kid": binding_kid.clone(),
                    })
                    .to_string(),
                )
                .map_err(|e| internal(e.to_string()))?,
            ),
            timeout: None,
        };
        // The same negotiated internal session the present leg uses (§10.3):
        // the oid4vci capability rides the `{flows:{}}` offer, and the flow's
        // events land in the engine's outbox under this session.
        let session = self.engine_session().await?;
        let ctx = RequestContext {
            principal: Some(
                Principal::new(self.participant_id.clone(), "headless")
                    .in_mode(self.server.config.principal_mode),
            ),
            session: Some(session),
            sender: self.participant_id.clone(),
            ..RequestContext::default()
        };
        self.server
            .runtime
            .start_flow(&ctx, &params)
            .await
            .map_err(|e| {
                // Surface the engine's `data.reason` (the flow-error detail the
                // generic RPC Display drops), so a failed issuance names its
                // cause — the credential-endpoint status, a host-ask failure —
                // in the response, not just "Flow error".
                let rpc = e.to_rpc();
                let reason = rpc
                    .data
                    .as_ref()
                    .and_then(|d| serde_json::from_str::<serde_json::Value>(d.get()).ok())
                    .and_then(|v| {
                        v.get("reason")
                            .and_then(|r| r.as_str())
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| rpc.message.clone());
                internal(format!(
                    "the issuance flow failed (flow {flow_id}): {reason} (rpc {})",
                    rpc.code
                ))
            })?;
        // The issued credentials leave the flow as the `wmp.flow.complete`
        // event — `FlowStartResult` carries none, and the headless holder has
        // no store-on-completion host ask — so read them from the engine outbox
        // and persist each. The flow ran in-process to completion before
        // `start_flow` returned, so the event is already logged.
        let session_id = self
            .session_id
            .lock()
            .await
            .clone()
            .ok_or_else(|| internal("no engine session after the issuance flow".to_owned()))?;
        let logged = self
            .server
            .outbox
            .replay(&session_id, 0)
            .map_err(|_| internal("the event log cannot replay".to_owned()))?;
        let completion = logged.iter().rev().find_map(|event| {
            let value: serde_json::Value = serde_json::from_slice(&event.data).ok()?;
            if value.get("method").and_then(serde_json::Value::as_str)
                != Some("wmp.flow.complete")
            {
                return None;
            }
            if value
                .pointer("/params/flow_id")
                .and_then(serde_json::Value::as_str)
                != Some(flow_id.as_str())
            {
                return None;
            }
            value.pointer("/params/result/credentials").cloned()
        });
        let mut stored: Vec<serde_json::Value> = Vec::new();
        if let Some(serde_json::Value::Array(entries)) = completion {
            for entry in &entries {
                let credential = match entry.get("credential").and_then(serde_json::Value::as_str)
                {
                    Some(c) if !c.is_empty() => c.to_owned(),
                    _ => continue,
                };
                // The completion entry's `format` is often empty; the push
                // flow and matcher expect `dc+sd-jwt` for an SD-JWT VC.
                let format = match entry.get("format").and_then(serde_json::Value::as_str) {
                    Some(f) if !f.is_empty() => f.to_owned(),
                    _ => "dc+sd-jwt".to_owned(),
                };
                // The matcher filters on the `vct`; read it from the issued
                // SD-JWT (the configuration id is not the vct). Fall back to the
                // configuration id only if the credential cannot be parsed.
                let credential_type = vct_of(&credential).unwrap_or_else(|| {
                    entry
                        .get("credential_configuration_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                });
                let record = self
                    .store
                    .put(StoredRecord {
                        id: String::new(),
                        format,
                        credential,
                        credential_type: credential_type.clone(),
                        display_name: None,
                        binding_kid: binding_kid.clone(),
                        stored_at: 0,
                    })
                    .map_err(|e| internal(e.to_string()))?;
                stored.push(json!({ "id": record.id, "credential_type": credential_type }));
            }
        }
        if stored.is_empty() {
            return Err(internal(format!(
                "the issuance flow completed but returned no credential to store (flow {flow_id})"
            )));
        }
        Ok(json!({
            "flow_id": flow_id,
            "binding_kid": binding_kid,
            "stored": stored,
        }))
    }
}

/// The `vct` of an issued SD-JWT (the matcher's filter key): the issuer JWT is
/// the part before the first `~`; its payload's `vct` claim.
fn vct_of(sd_jwt: &str) -> Option<String> {
    let issuer_jwt = sd_jwt.split('~').next()?;
    let payload = issuer_jwt.split('.').nth(1)?;
    let bytes = siros_codec::base64url::decode(payload).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims
        .get("vct")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
}

/// The flow's events from the engine's outbox (the same log the WMP
/// surface's SSE route replays): the progress steps and the terminal
/// event. The `wmp.flow.complete` payload carries OpenID4VP §14.2's
/// `redirect_uri` + `response_code` — the material the orchestrator's
/// completion leg needs (the code is one-time, §14.2's cross-device
/// surface; the direct_post answer's user-agent step is the wallet's to
/// relay, and the headless holder has no browser to walk it).
async fn flow_events(
    State(api): State<Api>,
    Path(flow_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session_id = api
        .session_id
        .lock()
        .await
        .clone()
        .ok_or_else(|| internal("no engine session yet: present first".to_owned()))?;
    let logged = api
        .server
        .outbox
        .replay(&session_id, 0)
        .map_err(|_| internal("the event log cannot replay from zero".to_owned()))?;
    let events: Vec<serde_json::Value> = logged
        .iter()
        .filter_map(|event| {
            let value: serde_json::Value = serde_json::from_slice(&event.data).ok()?;
            let logged_flow = value.pointer("/params/flow_id")?.as_str()?;
            if logged_flow != flow_id {
                return None;
            }
            Some(json!({
                "id": event.id,
                "method": value.get("method"),
                "params": value.get("params"),
            }))
        })
        .collect();
    Ok(Json(json!({
        "flow_id": flow_id,
        "session_id": session_id,
        "events": events,
    })))
}

impl Api {
    /// The joined group's relay backend URL, the holder's own member session
    /// id, and the group session id (the `to` for deliveries) — or a refusal
    /// if the holder has not joined a group yet. The `/wmp/send` and
    /// `/wmp/poll` surfaces and the auto-present responder all resolve the
    /// live group here — the `/join` result, shaped `{ backend, group_id,
    /// session.wmp.session_id }`.
    pub(crate) async fn wmp_group(&self) -> Result<(String, String, String), ApiError> {
        let joined = { self.joined.lock().await.clone() };
        let joined = joined.ok_or_else(|| {
            bad_request("the holder has not joined a group (POST /join first)".to_owned())
        })?;
        let backend = joined
            .get("backend")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| internal("the joined state carries no backend url".to_owned()))?
            .to_owned();
        let session_id = joined
            .get("session")
            .and_then(|s| s.get("wmp"))
            .and_then(|w| w.get("session_id"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| internal("the joined session carries no session_id".to_owned()))?
            .to_owned();
        let group_id = joined
            .get("group_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| internal("the joined state carries no group id".to_owned()))?
            .to_owned();
        Ok((backend, session_id, group_id))
    }

    /// A rustls client for the relay's WMP calls. The relay origin was
    /// validated at join; this reuses it by URL (DNS resolves normally). The
    /// `/wmp/*` routes build a short-lived one per request; the responder
    /// keeps one for its poll loop.
    pub(crate) fn wmp_client() -> Result<reqwest::Client, ApiError> {
        reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|e| internal(format!("the WMP client does not build: {e}")))
    }

    /// Poll the joined group's mailbox (`wmp.message.poll`) on an explicit
    /// client, returning the raw messages (no echo filtering). Shared by the
    /// auto-present responder's loop and the `/wmp/poll` route.
    pub(crate) async fn wmp_poll_on(
        &self,
        client: &reqwest::Client,
        backend: &str,
        session_id: &str,
    ) -> Result<Vec<serde_json::Value>, String> {
        let mut request = client.post(backend).json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "wmp.message.poll",
            "params": {
                "wmp": {
                    "version": VERSION,
                    "sender": self.participant_id,
                    "session_id": session_id,
                }
            },
        }));
        if let Some(token) = &self.relay_token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.map_err(|e| format!("poll send: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("poll answered {}", response.status()));
        }
        let body: serde_json::Value = response
            .json()
            .await
            .map_err(|e| format!("poll answer unreadable: {e}"))?;
        Ok(body
            .get("result")
            .and_then(|r| r.get("messages"))
            .and_then(|m| m.as_array())
            .cloned()
            .unwrap_or_default())
    }

    /// Deliver a message into the joined group (`wmp.message.deliver`, a
    /// notification the relay fans to every member) on an explicit client.
    /// Shared by the responder's receipt and the `/wmp/send` route.
    pub(crate) async fn wmp_deliver_on(
        &self,
        client: &reqwest::Client,
        backend: &str,
        session_id: &str,
        message: &OutgoingMessage<'_>,
    ) -> Result<(), String> {
        let mut params = serde_json::Map::new();
        params.insert(
            "wmp".to_owned(),
            json!({
                "version": VERSION,
                "sender": self.participant_id,
                "session_id": session_id,
            }),
        );
        // The group is addressed by `to` (the group session id); without it
        // the relay does not route a member's message into the group log.
        params.insert("to".to_owned(), json!(message.to));
        params.insert("content_type".to_owned(), json!(message.content_type));
        params.insert("body".to_owned(), json!({ "text": message.text }));
        if let Some(id) = message.in_reply_to {
            params.insert("in_reply_to".to_owned(), json!(id));
        }
        let mut request = client.post(backend).json(&json!({
            "jsonrpc": "2.0",
            "method": "wmp.message.deliver",
            "params": serde_json::Value::Object(params),
        }));
        if let Some(token) = &self.relay_token {
            request = request.bearer_auth(token);
        }
        let response = request
            .send()
            .await
            .map_err(|e| format!("deliver send: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("deliver answered {}", response.status()));
        }
        Ok(())
    }
}

/// An outgoing group message for [`Api::wmp_deliver_on`] — its recipients,
/// the id it replies to (if any), its content type and text. Grouped so the
/// deliver call stays within one message's worth of arguments.
pub(crate) struct OutgoingMessage<'a> {
    /// Recipients (session ids); the group session id for a broadcast.
    pub to: &'a [&'a str],
    /// The `wmp_message_id` this replies to, when it is one.
    pub in_reply_to: Option<&'a str>,
    /// The content type.
    pub content_type: &'a str,
    /// The message text.
    pub text: &'a str,
}

/// Whether a polled message is the holder's own echo — the same participant,
/// or the same session. The `/wmp/poll` surface drops these (an agent wants
/// the other members' messages, not its own sends back), the same guard the
/// auto-present responder applies before acting.
/// The JSON Canonicalization Scheme (RFC 8785) form of a JSON value. This build
/// has no `serde_json/preserve_order`, so `serde_json` sorts object keys and
/// emits compact, minimally escaped UTF-8 — which matches RFC 8785 for the
/// string and integer content the holder signs and hashes (ciphertext,
/// plaintext_hash, to, content_type, body, salt). A non-integer number in a
/// message body would need full ECMAScript number formatting; a follow-up if
/// such bodies appear.
fn jcs(value: &serde_json::Value) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(value).map_err(|e| internal(format!("jcs: {e}")))
}

/// The RFC 7638 JWK thumbprint (SHA-256, base64url) of an EC public JWK. Used as
/// the content signature header's `kid`, so a peer can bind the signature to the
/// `jwk` identity assertion that travels with the message.
fn jwk_thumbprint(jwk: &serde_json::Value) -> Result<String, ApiError> {
    let member = |name: &str| {
        jwk.get(name)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| internal(format!("the signer jwk has no {name}")))
    };
    // RFC 7638 §3.2: the required EC members only, in lexicographic order.
    let canonical = json!({
        "crv": member("crv")?,
        "kty": member("kty")?,
        "x": member("x")?,
        "y": member("y")?,
    });
    let bytes = jcs(&canonical)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(&bytes)))
}

pub(crate) fn is_own_echo(
    message: &serde_json::Value,
    participant_id: &str,
    session_id: &str,
) -> bool {
    let wmp = message.get("params").and_then(|p| p.get("wmp"));
    let sender = wmp
        .and_then(|w| w.get("sender"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let msg_session = wmp
        .and_then(|w| w.get("session_id"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    sender == participant_id || msg_session == session_id
}

/// The `/wmp/send` body: a message to deliver into the joined group.
#[derive(Deserialize)]
struct WmpSend {
    /// The message text.
    text: String,
    /// The `wmp_message_id` this is a reply to, when it is one.
    #[serde(default)]
    in_reply_to: Option<String>,
    /// The content type (default `text/plain`).
    #[serde(default)]
    content_type: Option<String>,
    /// The recipients (session ids). Omitted → the whole group (the group
    /// session id). Supply named member sessions for a private message.
    #[serde(default)]
    to: Option<Vec<String>>,
    /// When present, seal the content to this MLS group (spec §4): the
    /// `{to, content_type, body}` is encrypted and only the ciphertext travels,
    /// so the relay operator cannot read it. The MLS group must already be
    /// formed (via `/mls/group/*`); this is its base64url group id.
    #[serde(default)]
    mls: Option<WmpSendMls>,
}

/// The `mls` field of [`WmpSend`]: seal the content to an MLS group.
#[derive(Deserialize)]
struct WmpSendMls {
    /// The MLS group id (from `/mls/group/create` or `/mls/group/join`).
    /// Omitted → the holder's active bound group (the last create/join).
    #[serde(default)]
    group_id: Option<String>,
}

/// `POST /wmp/send` — deliver a message from the holder into the joined WMP
/// group, to every member, over the relay. The content is plaintext on this
/// path: the relay RPC (`wmp.message.deliver`) does not ride the engine's MLS
/// transport, so even with the `mls` feature on, MLS group encryption applies
/// to the `wmp.mls.*` surface between MLS members, not to this relay hop. An
/// external agent drives the holder's half of a group conversation through
/// here. With no `to`, it broadcasts to the group (the invite's group session
/// id).
async fn wmp_send(
    State(api): State<Api>,
    Json(body): Json<WmpSend>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (backend, session_id, group_id) = api.wmp_group().await?;
    let client = Api::wmp_client()?;
    let content_type = body.content_type.as_deref().unwrap_or("text/plain");
    // Default recipient: the group itself. An explicit `to` names members.
    let to_owned: Vec<String> = match body.to {
        Some(ref recipients) if !recipients.is_empty() => recipients.clone(),
        _ => vec![group_id],
    };
    let to: Vec<&str> = to_owned.iter().map(String::as_str).collect();
    // Sealed mode (spec §4): the `{to, content_type, body}` is encrypted to the
    // MLS group; only the ciphertext + routing metadata leave, so the relay
    // operator cannot read the content. The recipients live inside the cipher.
    if let Some(mls) = body.mls.as_ref() {
        // The group to seal to: the explicit id, else the active bound group.
        let group_id = match mls.group_id.clone() {
            Some(id) => id,
            None => api.mls_group.lock().await.clone().ok_or_else(|| {
                internal(
                    "no MLS group bound (POST /mls/group/create or /mls/group/join, \
                     or pass mls.group_id)"
                        .to_owned(),
                )
            })?,
        };
        // The §4 plaintext object: recipients, the inner content type and the
        // body, JCS-canonicalized (RFC 8785). An optional random salt backs the
        // plaintext_hash commitment so the hash cannot reveal a small plaintext.
        let commit_hash = matches!(
            std::env::var("HOLDER_MLS_PLAINTEXT_HASH")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes" | "on"
        );
        let b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut plain = serde_json::Map::new();
        plain.insert("to".to_owned(), json!(to_owned));
        plain.insert("content_type".to_owned(), json!(content_type));
        plain.insert("body".to_owned(), json!({ "text": body.text }));
        if commit_hash {
            let mut salt = [0u8; 16];
            getrandom::fill(&mut salt).map_err(|e| internal(format!("salt: {e}")))?;
            plain.insert("salt".to_owned(), json!(b64url.encode(salt)));
        }
        let plaintext = jcs(&serde_json::Value::Object(plain))?;
        let (ciphertext, epoch) = api
            .mls
            .encrypt(&group_id, &plaintext)
            .map_err(|e| internal(format!("mls encrypt: {e}")))?;
        // The §4 content object the signature covers and a peer reads from
        // `params`: {ciphertext[, plaintext_hash]}.
        let mut content = serde_json::Map::new();
        content.insert("ciphertext".to_owned(), json!(ciphertext));
        if commit_hash {
            content.insert(
                "plaintext_hash".to_owned(),
                json!({
                    "algorithm": "sha-256",
                    "value": b64url.encode(Sha256::digest(&plaintext)),
                }),
            );
        }
        let content = serde_json::Value::Object(content);
        // WMP Core §5.4 content signature over the content object (not sealed to
        // the group; integrity + a key identity assertion). x5c identity later.
        let (signature, signer_jwk, _kid) = api.sign_content(&content).await?;
        // The delivered envelope. A spec peer reads `ciphertext`/`plaintext_hash`
        // at the params top level and the metadata (encrypted, epoch, signature,
        // identity_assertions) under `params.wmp`. Our relay routes on
        // `body.text`, so the ciphertext also rides there — a spec peer ignores
        // `body`, our relay ignores the top-level members.
        let mut wmp = serde_json::Map::new();
        wmp.insert("version".to_owned(), json!(VERSION));
        wmp.insert("sender".to_owned(), json!(api.participant_id));
        wmp.insert("session_id".to_owned(), json!(session_id));
        wmp.insert("encrypted".to_owned(), json!(true));
        wmp.insert("epoch".to_owned(), json!(epoch));
        wmp.insert("signature".to_owned(), json!(signature));
        wmp.insert(
            "identity_assertions".to_owned(),
            json!([{ "type": "jwk", "jwk": signer_jwk }]),
        );
        let mut params = serde_json::Map::new();
        params.insert("wmp".to_owned(), serde_json::Value::Object(wmp));
        params.insert("to".to_owned(), json!(to));
        params.insert(
            "content_type".to_owned(),
            json!("application/wmp-mls+json"),
        );
        if let serde_json::Value::Object(ref map) = content {
            for (key, value) in map {
                params.insert(key.clone(), value.clone());
            }
        }
        let mut sealed_body = serde_json::Map::new();
        sealed_body.insert("text".to_owned(), json!(ciphertext));
        sealed_body.insert("encrypted".to_owned(), json!(true));
        sealed_body.insert("mls_group_id".to_owned(), json!(group_id));
        if let Some(id) = body.in_reply_to.as_deref() {
            sealed_body.insert("in_reply_to".to_owned(), json!(id));
        }
        params.insert("body".to_owned(), serde_json::Value::Object(sealed_body));
        api.wmp_deliver_sealed(&client, &backend, serde_json::Value::Object(params))
            .await
            .map_err(internal)?;
        return Ok(Json(
            json!({ "sent": true, "encrypted": true, "epoch": epoch, "to": to_owned }),
        ));
    }
    let message = OutgoingMessage {
        to: &to,
        in_reply_to: body.in_reply_to.as_deref(),
        content_type,
        text: &body.text,
    };
    api.wmp_deliver_on(&client, &backend, &session_id, &message)
        .await
        .map_err(internal)?;
    Ok(Json(json!({ "sent": true, "to": to_owned })))
}

/// `GET /wmp/poll` — read the joined group's mailbox. Returns the members'
/// messages (the holder's own echoes dropped), each the relay's message
/// object (`wmp_message_id`, `params.wmp.sender`, `params.body.text`). The
/// agent drives its own cursor/dedupe over `wmp_message_id`.
async fn wmp_poll(State(api): State<Api>) -> Result<Json<serde_json::Value>, ApiError> {
    let (backend, session_id, _group_id) = api.wmp_group().await?;
    let client = Api::wmp_client()?;
    let messages = api
        .wmp_poll_on(&client, &backend, &session_id)
        .await
        .map_err(internal)?;
    // The holder's bound MLS group, so a sealed message that names no group
    // (a spec peer's) still decrypts against the session's group.
    let default_group = api.mls_group.lock().await.clone();
    let messages: Vec<serde_json::Value> = messages
        .into_iter()
        .filter(|message| !is_own_echo(message, &api.participant_id, &session_id))
        .map(|message| api.open_if_sealed(message, default_group.as_deref()))
        .collect();
    Ok(Json(json!({ "messages": messages })))
}

impl Api {
    /// Mint-or-reuse the holder's WSCD signing key for sealed content; its kid.
    async fn mls_signer(&self) -> Result<String, ApiError> {
        let mut guard = self.mls_sign_kid.lock().await;
        if let Some(kid) = guard.as_ref() {
            return Ok(kid.clone());
        }
        let (kid, _jwk) = self
            .wscd
            .generate_key(siros_wscd_manager::Algorithm::ES256)
            .await
            .map_err(|e| internal(format!("mls signer key: {e}")))?;
        *guard = Some(kid.clone());
        Ok(kid)
    }

    /// Sign the sealed content (spec §4's content signature) with the holder's
    /// WSCD key: a compact ES256 JWS over `{ciphertext, epoch, mls_group_id}`
    /// (keys sorted via `BTreeMap`), plus the signer's public JWK. Verifiable
    /// with the JWK; a one-line swap to `x5c` once the holder has a cert.
    /// The WMP Core §5.4 content signature: a detached JWS (RFC 7515 App. F)
    /// with an unencoded payload (RFC 7797) over the JCS (RFC 8785) form of the
    /// content object `{ciphertext[, plaintext_hash]}`. Header is
    /// `{alg, b64:false, crit:["b64"], kid}`; the signing input is
    /// `b64url(header) + "." + JCS(content)` (the canonical content appended
    /// unencoded); the value is `b64url(header)..b64url(sig)` with the ECDSA
    /// signature in fixed-width R‖S (the WSCD returns raw ES256, which is that
    /// form). This is the shape go-wmp and wmp-js produce and verify. Returns
    /// the signature, the signer's public JWK, and the JWK thumbprint used as
    /// `kid`; x509 `x5c` identity is a later PKI step, `kid` names the key now.
    async fn sign_content(
        &self,
        content: &serde_json::Value,
    ) -> Result<(String, serde_json::Value, String), ApiError> {
        let key_kid = self.mls_signer().await?;
        let jwk = self
            .wscd
            .public_jwk(&key_kid)
            .await
            .map_err(|e| internal(format!("mls signer jwk: {e}")))?;
        let thumbprint = jwk_thumbprint(&jwk)?;
        let header = json!({
            "alg": "ES256",
            "b64": false,
            "crit": ["b64"],
            "kid": thumbprint,
        });
        let header_bytes =
            serde_json::to_vec(&header).map_err(|e| internal(format!("sign header: {e}")))?;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let protected = b64.encode(&header_bytes);
        let canonical = jcs(content)?;
        let mut signing_input = Vec::with_capacity(protected.len() + 1 + canonical.len());
        signing_input.extend_from_slice(protected.as_bytes());
        signing_input.push(b'.');
        signing_input.extend_from_slice(&canonical);
        let signature = self
            .wscd
            .sign(&key_kid, &signing_input)
            .await
            .map_err(|e| internal(format!("mls sign: {e}")))?;
        let value = format!("{protected}..{}", b64.encode(&signature));
        Ok((value, jwk, thumbprint))
    }

    /// Deliver an MLS-sealed message (spec §4): the caller built the params
    /// (`wmp.encrypted`, `epoch`, `mls_group_id`, `ciphertext`); this posts the
    /// `wmp.message.deliver`, which the relay carries as opaque ciphertext.
    pub(crate) async fn wmp_deliver_sealed(
        &self,
        client: &reqwest::Client,
        backend: &str,
        params: serde_json::Value,
    ) -> Result<(), String> {
        let mut request = client.post(backend).json(&json!({
            "jsonrpc": "2.0",
            "method": "wmp.message.deliver",
            "params": params,
        }));
        if let Some(token) = &self.relay_token {
            request = request.bearer_auth(token);
        }
        let response = request
            .send()
            .await
            .map_err(|e| format!("deliver send: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("deliver answered {}", response.status()));
        }
        // `wmp.message.deliver` is a notification: the relay returns an empty
        // body on success. Only a non-empty JSON-RPC `error` is a failure.
        let answer = response.text().await.unwrap_or_default();
        if !answer.trim().is_empty() {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&answer) {
                if let Some(err) = value.get("error") {
                    return Err(format!("deliver rejected: {err}"));
                }
            }
        }
        Ok(())
    }

    /// Deliver an MLS group-lifecycle control message (spec §3) to the transport
    /// group over the relay. It rides the same `wmp.message.deliver` the relay
    /// routes on `to` + `body.text`, so a non-empty `body.text` is set and the
    /// structured control fields ride alongside under `body`. It is not sealed:
    /// `open_if_sealed` leaves it alone (no `body.encrypted`).
    pub(crate) async fn wmp_deliver_control(
        &self,
        client: &reqwest::Client,
        backend: &str,
        session_id: &str,
        to: &[&str],
        control: &str,
        mut body: serde_json::Map<String, serde_json::Value>,
    ) -> Result<(), String> {
        body.insert("mls_control".to_owned(), json!(control));
        if !body.contains_key("text") {
            // Keep the relay (which routes on body.text) from dropping it.
            body.insert("text".to_owned(), json!(control));
        }
        let mut params = serde_json::Map::new();
        params.insert(
            "wmp".to_owned(),
            json!({
                "version": VERSION,
                "sender": self.participant_id,
                "session_id": session_id,
            }),
        );
        params.insert("to".to_owned(), json!(to));
        params.insert(
            "content_type".to_owned(),
            json!("application/wmp-mls-control+json"),
        );
        params.insert("body".to_owned(), serde_json::Value::Object(body));
        self.wmp_deliver_control_post(client, backend, serde_json::Value::Object(params))
            .await
    }

    /// Post a control `wmp.message.deliver` (a notification): shares the
    /// tolerant empty-body handling of [`Api::wmp_deliver_sealed`].
    async fn wmp_deliver_control_post(
        &self,
        client: &reqwest::Client,
        backend: &str,
        params: serde_json::Value,
    ) -> Result<(), String> {
        self.wmp_deliver_sealed(client, backend, params).await
    }

    /// Announce this holder's KeyPackage to the transport group so the group's
    /// coordinator can add it (spec §2.3 over the relay). A fresh KeyPackage
    /// each call.
    pub(crate) async fn mls_announce_keypackage(
        &self,
        client: &reqwest::Client,
        backend: &str,
        session_id: &str,
        transport_group: &str,
    ) -> Result<(), String> {
        let kp = self
            .mls
            .generate_key_package(1)
            .map_err(|e| format!("mls keypackage: {e}"))?;
        let mut body = serde_json::Map::new();
        body.insert("cipher_suite".to_owned(), json!(1));
        body.insert("key_package".to_owned(), json!(kp.key_package));
        self.wmp_deliver_control(client, backend, session_id, &[transport_group], "keypackage", body)
            .await
    }

    /// Process one polled message as an MLS group-lifecycle control message
    /// (spec §3) for the auto-distribution loop. Returns `Ok(true)` when the
    /// message was an MLS control (and was handled), `Ok(false)` when it was
    /// not (the caller falls through to its own handling). The transport group
    /// is the relay group the holder joined; the MLS group is carried inside.
    pub(crate) async fn handle_mls_control(
        &self,
        client: &reqwest::Client,
        backend: &str,
        session_id: &str,
        transport_group: &str,
        message: &serde_json::Value,
    ) -> Result<bool, String> {
        let body = message.get("params").and_then(|p| p.get("body"));
        let Some(control) = body
            .and_then(|b| b.get("mls_control"))
            .and_then(serde_json::Value::as_str)
        else {
            return Ok(false);
        };
        let sender = message
            .get("params")
            .and_then(|p| p.get("wmp"))
            .and_then(|w| w.get("sender"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        match control {
            // A peer opened an MLS group. If this holder is not already in a
            // group, announce its KeyPackage so the coordinator adds it.
            "group.create" => {
                if self.mls_group.lock().await.is_none() {
                    self.mls_announce_keypackage(client, backend, session_id, transport_group)
                        .await?;
                    eprintln!("[mls-auto] announced keypackage after {sender}'s group.create");
                }
                Ok(true)
            }
            // A peer announced a KeyPackage. Only the coordinator (the holder
            // that created the group) adds it, once per participant.
            "keypackage" => {
                let Some(group_id) = self.mls_owned_group.lock().await.clone() else {
                    return Ok(true);
                };
                if sender.is_empty() || self.mls_added.lock().await.contains(sender) {
                    return Ok(true);
                }
                let key_package = body
                    .and_then(|b| b.get("key_package"))
                    .and_then(serde_json::Value::as_str)
                    .ok_or("keypackage announce carries no key_package")?;
                let (commit, welcome) = self
                    .mls
                    .add_member(&group_id, key_package)
                    .map_err(|e| format!("mls add: {e}"))?;
                let mut add_body = serde_json::Map::new();
                add_body.insert("group_id".to_owned(), json!(group_id));
                add_body.insert("participant".to_owned(), json!(sender));
                add_body.insert("commit".to_owned(), json!(commit));
                add_body.insert("welcome".to_owned(), json!(welcome));
                self.wmp_deliver_control(
                    client,
                    backend,
                    session_id,
                    &[transport_group],
                    "group.add",
                    add_body,
                )
                .await?;
                self.mls_added.lock().await.insert(sender.to_owned());
                eprintln!("[mls-auto] added {sender} to {group_id}");
                Ok(true)
            }
            // A member was added. The named participant processes the Welcome
            // and joins; existing members advance by processing the Commit.
            "group.add" => {
                let group_id = body
                    .and_then(|b| b.get("group_id"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                let participant = body
                    .and_then(|b| b.get("participant"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                if participant == self.participant_id {
                    if self.mls_group.lock().await.is_none() {
                        let welcome = body
                            .and_then(|b| b.get("welcome"))
                            .and_then(serde_json::Value::as_str)
                            .ok_or("group.add carries no welcome")?;
                        let (joined_group, epoch) = self
                            .mls
                            .process_welcome(welcome)
                            .map_err(|e| format!("mls join: {e}"))?;
                        *self.mls_group.lock().await = Some(joined_group.clone());
                        eprintln!("[mls-auto] joined {joined_group} (epoch {epoch})");
                    }
                } else if self.mls_group.lock().await.as_deref() == Some(group_id) {
                    let commit = body
                        .and_then(|b| b.get("commit"))
                        .and_then(serde_json::Value::as_str)
                        .ok_or("group.add carries no commit")?;
                    let epoch = self
                        .mls
                        .process_commit(group_id, commit)
                        .map_err(|e| format!("mls commit: {e}"))?;
                    eprintln!("[mls-auto] advanced to epoch {epoch} on add of {participant}");
                }
                Ok(true)
            }
            other => {
                eprintln!("[mls-auto] ignoring unknown control {other}");
                Ok(true)
            }
        }
    }

    /// If a polled message is MLS-sealed (spec §4, `wmp.encrypted`), decrypt its
    /// `ciphertext` with the named group and attach the recovered content under
    /// `params.decrypted` (+ `decrypted_epoch`); a failure attaches
    /// `params.decrypt_error`. A plaintext message passes through unchanged.
    pub(crate) fn open_if_sealed(
        &self,
        mut message: serde_json::Value,
        default_group: Option<&str>,
    ) -> serde_json::Value {
        let params = message.get("params");
        let body = params.and_then(|p| p.get("body"));
        // `encrypted` lives under `params.wmp` (spec envelope) or `body` (our
        // relay-routed shape).
        let encrypted = params
            .and_then(|p| p.get("wmp"))
            .and_then(|w| w.get("encrypted"))
            .and_then(serde_json::Value::as_bool)
            .or_else(|| {
                body.and_then(|b| b.get("encrypted"))
                    .and_then(serde_json::Value::as_bool)
            })
            .unwrap_or(false);
        // The ciphertext is a `params` top-level member (spec) or `body.text`
        // (ours, so our relay can route it).
        let ciphertext = params
            .and_then(|p| p.get("ciphertext"))
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                body.and_then(|b| b.get("text"))
                    .and_then(serde_json::Value::as_str)
            })
            .map(str::to_owned);
        // The MLS group: our `body.mls_group_id` hint, else the holder's bound
        // group (a spec peer's message names no group — it is the session's).
        let group_id = body
            .and_then(|b| b.get("mls_group_id"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .or_else(|| default_group.map(str::to_owned));
        // The optional plaintext_hash commitment (spec top-level), to verify.
        let plaintext_hash = params
            .and_then(|p| p.get("plaintext_hash"))
            .and_then(|h| h.get("value"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        // Clone the message id while the immutable borrow of `params` is still
        // live, so the mutable borrows below do not conflict.
        let message_id = message
            .get("wmp_message_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        if !encrypted {
            return message;
        }
        // Return the cached plaintext if this message was opened before.
        if let Some(id) = message_id.as_deref() {
            let cached = self
                .mls_plaintext
                .lock()
                .ok()
                .and_then(|cache| cache.get(id).cloned());
            if let Some(content) = cached {
                if let Some(params) = message.get_mut("params").and_then(|p| p.as_object_mut()) {
                    params.insert("decrypted".to_owned(), content);
                    params.insert("decrypted_cached".to_owned(), json!(true));
                }
                return message;
            }
        }
        let (Some(group_id), Some(ciphertext)) = (group_id, ciphertext) else {
            return message;
        };
        let b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let outcome = match self.mls.decrypt(&group_id, &ciphertext) {
            Ok((plaintext, epoch)) => {
                // Verify the plaintext_hash commitment when the sender made one.
                let hash_ok = plaintext_hash
                    .as_deref()
                    .map(|want| b64url.encode(Sha256::digest(&plaintext)) == want);
                match serde_json::from_slice::<serde_json::Value>(&plaintext) {
                    Ok(content) => Ok((content, epoch, hash_ok)),
                    Err(e) => Err(format!("the decrypted content is not JSON: {e}")),
                }
            }
            Err(e) => Err(format!("mls decrypt: {e}")),
        };
        if let Some(params) = message.get_mut("params").and_then(|p| p.as_object_mut()) {
            match outcome {
                Ok((content, epoch, hash_ok)) => {
                    // Cache the plaintext so later polls of the same message
                    // return it instead of failing the second decrypt.
                    if let Some(id) = message_id {
                        if let Ok(mut cache) = self.mls_plaintext.lock() {
                            cache.insert(id, content.clone());
                        }
                    }
                    params.insert("decrypted".to_owned(), content);
                    params.insert("decrypted_epoch".to_owned(), json!(epoch));
                    if let Some(ok) = hash_ok {
                        params.insert("plaintext_hash_ok".to_owned(), json!(ok));
                    }
                }
                Err(detail) => {
                    params.insert("decrypt_error".to_owned(), json!(detail));
                }
            }
        }
        message
    }
}

/// The cipher-suite body shared by the keypackage and create routes.
#[derive(Deserialize)]
struct MlsCipherSuite {
    /// The MLS cipher suite (default 1 — the MUST-support suite, spec §2.1).
    #[serde(default)]
    cipher_suite: Option<i64>,
}

/// The `/mls/group/add` body.
#[derive(Deserialize)]
struct MlsAdd {
    /// The group to add the member to.
    group_id: String,
    /// The member's base64url KeyPackage.
    key_package: String,
}

/// The `/mls/group/join` body.
#[derive(Deserialize)]
struct MlsJoin {
    /// The base64url Welcome the adder produced.
    welcome: String,
}

/// The `/mls/group/commit` body.
#[derive(Deserialize)]
struct MlsCommit {
    /// The group the commit advances.
    group_id: String,
    /// The base64url Commit to process.
    commit: String,
}

/// `POST /mls/keypackage` — mint a fresh KeyPackage (spec §2.3) to hand a group
/// creator so it can add this holder.
async fn mls_keypackage(
    State(api): State<Api>,
    Json(body): Json<MlsCipherSuite>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let suite = body.cipher_suite.unwrap_or(1);
    let kp = api
        .mls
        .generate_key_package(suite)
        .map_err(|e| internal(format!("mls keypackage: {e}")))?;
    Ok(Json(json!({
        "id": kp.id,
        "cipher_suite": kp.cipher_suite,
        "key_package": kp.key_package,
    })))
}

/// `POST /mls/group/create` — create an MLS group (spec §3.1), epoch 0. The
/// holder is the sole member; add others with `/mls/group/add`.
async fn mls_group_create(
    State(api): State<Api>,
    Json(body): Json<MlsCipherSuite>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let suite = body.cipher_suite.unwrap_or(1);
    let (group_id, _welcomes) = api
        .mls
        .create_group(suite, "", &[])
        .map_err(|e| internal(format!("mls create: {e}")))?;
    // Bind it as the active group so `/wmp/send` with `"mls": {}` seals to it,
    // and record it as the group this holder coordinates (auto-distribution:
    // this holder becomes the sole adder for KeyPackage announces).
    *api.mls_group.lock().await = Some(group_id.clone());
    *api.mls_owned_group.lock().await = Some(group_id.clone());
    // Announce the new group to the transport group so joiners send their
    // KeyPackages. Best-effort: the manual `/mls/*` routes still work if this
    // holder has not joined a transport group or the broadcast fails.
    if let Ok((backend, session_id, transport_group)) = api.wmp_group().await {
        if let Ok(client) = Api::wmp_client() {
            let mut body = serde_json::Map::new();
            body.insert("group_id".to_owned(), json!(group_id));
            body.insert("cipher_suite".to_owned(), json!(suite));
            if let Err(err) = api
                .wmp_deliver_control(
                    &client,
                    &backend,
                    &session_id,
                    &[transport_group.as_str()],
                    "group.create",
                    body,
                )
                .await
            {
                eprintln!("[mls-auto] group.create broadcast: {err}");
            }
        }
    }
    Ok(Json(json!({ "group_id": group_id, "epoch": 0 })))
}

/// `POST /mls/group/add` — add a member by its KeyPackage (spec §3.3). Returns
/// the Commit (already merged here) and the Welcome to hand the new member.
async fn mls_group_add(
    State(api): State<Api>,
    Json(body): Json<MlsAdd>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (commit, welcome) = api
        .mls
        .add_member(&body.group_id, &body.key_package)
        .map_err(|e| internal(format!("mls add: {e}")))?;
    Ok(Json(json!({ "commit": commit, "welcome": welcome })))
}

/// `POST /mls/group/join` — process a Welcome (spec §3.2): join the group.
async fn mls_group_join(
    State(api): State<Api>,
    Json(body): Json<MlsJoin>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (group_id, epoch) = api
        .mls
        .process_welcome(&body.welcome)
        .map_err(|e| internal(format!("mls join: {e}")))?;
    // Bind it as the active group so `/wmp/send` with `"mls": {}` seals to it.
    *api.mls_group.lock().await = Some(group_id.clone());
    Ok(Json(json!({ "group_id": group_id, "epoch": epoch })))
}

/// `POST /mls/group/commit` — process an incoming Commit (an add/remove/update
/// another member produced), advancing this holder's epoch.
async fn mls_group_commit(
    State(api): State<Api>,
    Json(body): Json<MlsCommit>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let epoch = api
        .mls
        .process_commit(&body.group_id, &body.commit)
        .map_err(|e| internal(format!("mls commit: {e}")))?;
    Ok(Json(json!({ "epoch": epoch })))
}

#[cfg(test)]
mod tests {
    use super::{is_own_echo, jcs, jwk_thumbprint};
    use serde_json::json;

    fn message(sender: &str, session: &str) -> serde_json::Value {
        json!({ "params": { "wmp": { "sender": sender, "session_id": session } } })
    }

    #[test]
    fn own_echo_matches_participant_or_session() {
        // Same participant → echo.
        assert!(is_own_echo(&message("me", "other-sess"), "me", "my-sess"));
        // Same session → echo.
        assert!(is_own_echo(&message("someone", "my-sess"), "me", "my-sess"));
        // A different member on a different session → not an echo.
        assert!(!is_own_echo(
            &message("someone", "their-sess"),
            "me",
            "my-sess"
        ));
    }

    #[test]
    fn missing_wmp_block_is_not_a_false_echo() {
        // A message with no `params.wmp` is not treated as our echo: a joined
        // holder's participant id and session id are never empty.
        assert!(!is_own_echo(&json!({}), "me", "my-sess"));
    }

    #[test]
    fn jcs_matches_go_wmp_for_the_sealed_plaintext() {
        // The exact bytes go-wmp's jcs.Marshal produces for the same input
        // (verified by running go-wmp/pkg/wmp/jcs): sorted keys, compact. Our
        // sealed plaintext must be byte-identical for cross-implementation
        // decryption and plaintext_hash to agree.
        let plain = json!({
            "to": ["ses-da79ea156a0d145550cd7e5363d45fbd"],
            "content_type": "text/plain",
            "body": { "text": "auto-dist works" },
        });
        let expected = r#"{"body":{"text":"auto-dist works"},"content_type":"text/plain","to":["ses-da79ea156a0d145550cd7e5363d45fbd"]}"#;
        assert_eq!(jcs(&plain).expect("jcs"), expected.as_bytes());
    }

    #[test]
    fn jcs_sorts_the_signed_content_object() {
        // The content object a peer signs/verifies: {ciphertext[, plaintext_hash]}.
        let content = json!({
            "ciphertext": "AAEAAh...",
            "plaintext_hash": { "algorithm": "sha-256", "value": "DIGEST" },
        });
        let expected =
            r#"{"ciphertext":"AAEAAh...","plaintext_hash":{"algorithm":"sha-256","value":"DIGEST"}}"#;
        assert_eq!(jcs(&content).expect("jcs"), expected.as_bytes());
    }

    #[test]
    fn jwk_thumbprint_uses_only_required_members() {
        // RFC 7638: the thumbprint is over crv,kty,x,y only — extra members
        // (and member order in the input) must not change it.
        let bare = json!({ "kty": "EC", "crv": "P-256", "x": "AAAA", "y": "BBBB" });
        let noisy = json!({
            "use": "sig", "kid": "ignore-me", "y": "BBBB",
            "x": "AAAA", "crv": "P-256", "kty": "EC", "alg": "ES256",
        });
        assert_eq!(
            jwk_thumbprint(&bare).expect("bare"),
            jwk_thumbprint(&noisy).expect("noisy")
        );
    }
}