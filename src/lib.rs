// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The headless holder: the engine with policy and a WSCD in place of a
//! screen — the organization's credential custodian for the business
//! wallet (the headless design v0.2's first milestone: engine-core embed
//! + sealed store + softkey custody + policy consent + the WMP peer).
//!
//! Everything fails closed: an unconfigured policy refuses every
//! disclosure, an unheld key refuses every sign, and no ask is ever
//! answered by a silent yes.

// The workspace's zero-panic discipline (scripts/check_panic_sites.py
// enforces the root deny on every crate — the fail-fast paths are the
// binary's own main_entry's process exits).
#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]

pub mod admin_auth;
pub mod api;
pub mod host;
pub mod policy;
pub mod push;
pub mod responder;
pub mod store;
pub mod wscd;

use std::sync::Arc;

use engine_adapter_server::config::Config as ServerConfig;
use engine_adapter_server::EngineServer;
use wmp_core::invitation::MemoryInvitationStore;
use wmp_core::session::MemorySessionStore;

use host::HeadlessHost;
use policy::ConsentPolicy;
use store::{RecordSeal, SealedStore, StoreError};
use wscd::Wscd;

/// The holder's own configuration (the environment).
#[derive(Debug, Clone)]
pub struct HolderConfig {
    /// The WMP listen address (the engine's own HTTP+SSE surface).
    pub listen_addr: String,
    /// The admin/presenter API's listen address.
    pub api_addr: String,
    /// Base64url HS256 key for the admin API's short-lived bearer tokens.
    /// Required: the holder refuses to assemble without at least 32 bytes.
    pub admin_auth_key: String,
    /// The `aud` every admin bearer must carry.
    pub admin_audience: String,
    /// The sealed store's file path.
    pub store_path: String,
    /// The WSCD's keys file path.
    pub wscd_path: String,
    /// The consent policy's `/v1/evaluate` endpoint (empty = fail-closed).
    pub pdp_url: String,
    /// The policy endpoint's bearer.
    pub pdp_token: String,
    /// The relay to join (the invite's own backend wins).
    pub relay_url: String,
    /// The relay's engine bearer, when its /wmp requires one.
    pub relay_token: String,
    /// This holder's participant id (ebcore:iso6523:…).
    pub participant_id: String,
    /// The engine's PDP (the trust side) — the same go-trust.
    pub engine_pdp_url: String,
    /// The engine's PDP bearer.
    pub engine_pdp_token: String,
    /// The seal's own key file (the ECDH-ES pair whose private half
    /// opens the store). Default: the store's sibling, so one volume
    /// carries both.
    pub seal_path: String,
    /// The standing amr policy (EC TS12 v1.0.1 §3.6):
    /// comma-separated `category:method` pairs naming the factors the
    /// deployment's custody and policy posture back — a TS12
    /// presentation claims them in its KB-JWT. Empty (the default) is
    /// the unconfigured state: every TS12 presentation refuses
    /// (fail-closed — the holder claims no factor it cannot back).
    pub amr_factors: String,
}

impl HolderConfig {
    /// From the environment, with the given defaults.
    pub fn from_env() -> Self {
        let env =
            |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_owned());
        Self {
            listen_addr: env("HOLDER_LISTEN_ADDR", "0.0.0.0:8780"),
            api_addr: env("HOLDER_API_ADDR", "127.0.0.1:8781"),
            admin_auth_key: env("HOLDER_ADMIN_AUTH_KEY", ""),
            admin_audience: env("HOLDER_ADMIN_AUDIENCE", admin_auth::DEFAULT_ADMIN_AUDIENCE),
            store_path: env("HOLDER_STORE_PATH", "/data/holder/store.json"),
            wscd_path: env("HOLDER_WSCD_PATH", "/data/holder/wscd-keys.json"),
            pdp_url: env("HOLDER_PDP_URL", ""),
            pdp_token: env("HOLDER_PDP_TOKEN", ""),
            relay_url: env("HOLDER_RELAY_URL", ""),
            relay_token: env("HOLDER_RELAY_TOKEN", ""),
            participant_id: env("HOLDER_PARTICIPANT_ID", ""),
            engine_pdp_url: env("ENGINE_PDP_URL", ""),
            engine_pdp_token: env("ENGINE_PDP_TOKEN", ""),
            seal_path: env(
                "HOLDER_SEAL_PATH",
                &format!(
                    "{}.seal",
                    env("HOLDER_STORE_PATH", "/data/holder/store.json")
                ),
            ),
            amr_factors: env("HOLDER_AMR_FACTORS", ""),
        }
    }
}

/// The seal over the stored records: a JWE (ECDH-ES + A256GCM) to the
/// holder's own sealing key — a dedicated P-256 pair the seal itself
/// holds, NOT the WSCD's signing key. A sealing key is not a signing
/// key: the WSCD's `public_key_jwk` is public-only (ECDH-ES decryption
/// needs the private half) and carries no `alg` (jose-rs's one-shot
/// encrypt refuses a key without one) — and its `generate_key` mints a
/// fresh pair per call, so a seal over the WSCD's key would both fail
/// to seal and orphan the store at every boot. The seal's pair lives in
/// its own 0600 file (default: the store's sibling, so one volume
/// carries both); the private half never leaves it.
pub struct JweSeal {
    key: serde_json::Value,
}

impl JweSeal {
    /// The sealing pair at `path`: loaded when the file exists (the
    /// first boot's key serves every later boot), generated and written
    /// 0600 when it does not.
    pub fn open(path: &std::path::Path) -> Result<Self, StoreError> {
        let load = |text: String| -> Result<Self, StoreError> {
            let key: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
                StoreError::Seal(format!("the sealing key file does not parse: {e}"))
            })?;
            Ok(Self { key })
        };
        match std::fs::read_to_string(path) {
            Ok(text) => load(text),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // The key file's parent: the first boot of a fresh
                // container has no /data/holder until something makes
                // it (the CI probe's holder runs with no volume; the
                // seal opens before the store, so the seal is the maker).
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        StoreError::Seal(format!("the sealing key file's directory: {e}"))
                    })?;
                }
                let mut jwk = jose_rs::jwk::generate::generate_ec("P-256")
                    .map_err(|e| StoreError::Seal(format!("the sealing pair: {e}")))?;
                // The JWK's alg pin: jose-rs's one-shot encrypt reads
                // the key management algorithm from the key (RFC 7518
                // §4.6 ECDH-ES; the derived-key operation is the one
                // `check_op` permits for an agreement algorithm).
                jwk.alg = Some(jose_rs::algorithm::JweAlgorithm::EcdhEs.as_str().to_owned());
                jwk.use_ = Some("enc".to_owned());
                let text = serde_json::to_string(&jwk)
                    .map_err(|e| StoreError::Seal(format!("the sealing pair: {e}")))?;
                let mut file = match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                {
                    Ok(file) => file,
                    // A concurrent boot won the create: its key serves
                    // this boot too (one holder, one pair).
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        return load(std::fs::read_to_string(path).map_err(|e| {
                            StoreError::Seal(format!("the sealing key file: {e}"))
                        })?);
                    }
                    Err(err) => {
                        return Err(StoreError::Seal(format!("the sealing key file: {err}")))
                    }
                };
                #[cfg(unix)]
                {
                    use std::io::Write as _;
                    use std::os::unix::fs::PermissionsExt as _;
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))
                        .map_err(|e| StoreError::Seal(format!("the key file's mode: {e}")))?;
                    file.write_all(text.as_bytes())
                        .map_err(|e| StoreError::Seal(format!("the key file: {e}")))?;
                }
                #[cfg(not(unix))]
                {
                    return Err(StoreError::Seal(
                        "the non-Unix holder does not persist the sealing key".to_owned(),
                    ));
                }
                load(text)
            }
            Err(err) => Err(StoreError::Seal(format!("the sealing key file: {err}"))),
        }
    }

    /// The sealing key's public half, for display and diagnostics.
    #[must_use]
    pub fn public_jwk(&self) -> serde_json::Value {
        let mut public = self.key.clone();
        if let Some(object) = public.as_object_mut() {
            object.remove("d");
        }
        public
    }
}

impl RecordSeal for JweSeal {
    fn seal(&self, plaintext: &[u8]) -> Result<String, StoreError> {
        let jwk: jose_rs::jwk::Jwk = serde_json::from_value(self.key.clone())
            .map_err(|e| StoreError::Seal(format!("the sealing JWK: {e}")))?;
        let sealed = jose_rs::jwe::compact::encrypt_with_jwk(
            &jwk,
            plaintext,
            jose_rs::algorithm::JweEncryption::A256GCM,
        )
        .map_err(|e| StoreError::Seal(format!("the JWE: {e}")))?;
        Ok(sealed)
    }

    fn unseal(&self, sealed: &str) -> Result<Vec<u8>, StoreError> {
        let jwk: jose_rs::jwk::Jwk = serde_json::from_value(self.key.clone())
            .map_err(|e| StoreError::Seal(format!("the sealing JWK: {e}")))?;
        jose_rs::jwe::compact::decrypt_with_jwk(&jwk, sealed)
            .map_err(|e| StoreError::Seal(format!("the JWE: {e}")))
    }
}

/// The assembled holder: the engine server with the headless host, the
/// admin API's router, and the shared state.
pub struct Holder {
    pub server: Arc<EngineServer>,
    pub router: axum::Router,
    /// The shared API state, so the binary can spawn the auto-present
    /// responder against the same joined-session store the routes use.
    pub api: api::Api,
}

impl Holder {
    pub async fn assemble(config: HolderConfig) -> Result<Self, String> {
        let wscd = Arc::new(Wscd::softkey(config.wscd_path.into()).map_err(|e| e.to_string())?);
        let seal =
            JweSeal::open(std::path::Path::new(&config.seal_path)).map_err(|e| e.to_string())?;
        let store = Arc::new(
            SealedStore::open(std::path::Path::new(&config.store_path), Arc::new(seal))
                .map_err(|e| e.to_string())?,
        );
        let policy = Arc::new(ConsentPolicy::new(&config.pdp_url, &config.pdp_token));
        // The standing amr policy parses at load: a malformed factor
        // list refuses the boot (the design §4.4), never a runtime
        // surprise mid-presentation.
        let amr = host::parse_amr_factors(&config.amr_factors)?;
        let host = Arc::new(HeadlessHost::with_amr(
            store.clone(),
            wscd.clone(),
            policy.clone(),
            amr,
        ));

        let mut server_config = ServerConfig::from_env();
        server_config.listen_addr = config.listen_addr.clone();
        if !config.engine_pdp_url.is_empty() {
            server_config.pdp_url = config.engine_pdp_url.clone();
            server_config.pdp_token = config.engine_pdp_token.clone();
        }
        let server = Arc::new(EngineServer::with_stores_and_host(
            server_config,
            Arc::new(MemorySessionStore::new()),
            Arc::new(MemoryInvitationStore::new()),
            host,
        ));

        let auth = Arc::new(
            match admin_auth::AdminAuth::new(&config.admin_auth_key, &config.admin_audience) {
                Ok(auth) => auth,
                Err(error) => {
                    // No usable admin key: boot with the admin API disabled
                    // (every request refused) rather than failing to assemble, so
                    // a deployment that only needs the public WMP surface is not
                    // bricked. The empty key set is itself the security guarantee.
                    eprintln!("headless-holder: the admin API is DISABLED ({error}); set HOLDER_ADMIN_AUTH_KEY (>= 32 bytes) to enable it");
                    admin_auth::AdminAuth::disabled(&config.admin_audience)
                }
            },
        );
        let api = api::Api {
            auth,
            server: server.clone(),
            store: store.clone(),
            wscd,
            policy,
            relay_url: config.relay_url.clone(),
            participant_id: config.participant_id.clone(),
            // The holder's own MLS provider (one keystore for all its groups).
            mls: Arc::new(
                wmp_mls::OpenMlsProvider::for_identity(&config.participant_id)
                    .map_err(|e| format!("the MLS provider does not build: {e}"))?,
            ),
            mls_group: Arc::new(tokio::sync::Mutex::new(None)),
            mls_sign_kid: Arc::new(tokio::sync::Mutex::new(None)),
            mls_plaintext: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            mls_owned_group: Arc::new(tokio::sync::Mutex::new(None)),
            mls_added: Arc::new(tokio::sync::Mutex::new(std::collections::HashSet::new())),
            mls_announced: Arc::new(tokio::sync::Mutex::new(false)),
            relay_token: (!config.relay_token.is_empty()).then(|| config.relay_token.clone()),
            joined: Arc::new(tokio::sync::Mutex::new(None)),
            session_id: Arc::new(tokio::sync::Mutex::new(None)),
        };
        let router = api::router(api.clone());
        Ok(Self { server, router, api })
    }
}