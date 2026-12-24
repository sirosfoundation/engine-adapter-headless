// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The headless holder's admin and presenter API — the acceptance round's
//! drive surface (the relay's three calls: join, store-load, present).

use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use engine_adapter_server::EngineServer;
use wmp_core::context::RequestContext;
use wmp_core::invitation::parse_invitation_uri;
use wmp_core::methods::{FlowStartParams, SessionCreateParams};
use wmp_core::principal::Principal;
use wmp_core::session::{Session, SessionStore};
use wmp_core::types::Metadata;
use wmp_core::version::VERSION;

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
        .route("/issue", post(issue).layer(write))
        .route("/present", post(present).layer(present_auth.clone()))
        .route("/present/push", post(present_push).layer(present_auth))
        .route("/flows/{flow_id}/events", get(flow_events).layer(read))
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
    let answer = json!({
        "backend": backend.url.as_str(),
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
