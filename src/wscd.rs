// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The WSCD custody: the softkey plugin behind the headless holder's
//! signing (the dev/staging posture of the design §6 — the PKCS#11/HSM
//! plugin is the production follow-up, the same trait away).
//!
//! The keys never leave the plugin; the host sees signatures and public
//! JWKs only.

use std::sync::Arc;

use siros_wscd_manager::plugins::softkey::SoftkeyPlugin;
use siros_wscd_manager::{
    Algorithm, AuthCallback, KeyId, OperationProgress, ProgressCallback, WscdManager, WscdPlugin,
};

/// The custody error surface.
#[derive(Debug, thiserror::Error)]
pub enum WscdError {
    #[error("the wscd refused: {0}")]
    Plugin(String),
    #[error("the named key is not held: {0}")]
    UnknownKey(String),
}

/// The no-op auth/progress callbacks: the softkey plugin needs no
/// authentication (its own doc row) and the headless host has no UI to
/// spin.
struct NoneAuth;
struct NoneProgress;

#[async_trait::async_trait]
impl AuthCallback for NoneAuth {
    async fn request_pin(
        &self,
        plugin_id: &str,
    ) -> siros_wscd_manager::Result<siros_wscd_manager::Secret> {
        Err(siros_wscd_manager::WscdError::Plugin(format!(
            "{plugin_id}: the headless holder has no PIN source"
        )))
    }
    async fn request_webauthn_assertion(
        &self,
        plugin_id: &str,
        _challenge: &[u8],
        _rp_id: &str,
        _allowed_credentials: &[Vec<u8>],
    ) -> siros_wscd_manager::Result<Vec<u8>> {
        Err(siros_wscd_manager::WscdError::Plugin(format!(
            "{plugin_id}: the headless holder has no WebAuthn source"
        )))
    }
}

#[async_trait::async_trait]
impl ProgressCallback for NoneProgress {
    async fn on_progress(&self, _progress: OperationProgress) {}
}

/// The holder's WSCD: one softkey-backed manager.
pub struct Wscd {
    manager: tokio::sync::Mutex<WscdManager>,
    plugin: Arc<SoftkeyPlugin>,
}

impl Wscd {
    /// Opens the softkey-backed WSCD with its keys file.
    pub fn softkey(keys_file: std::path::PathBuf) -> Result<Self, WscdError> {
        let plugin = SoftkeyPlugin::with_keys_file(keys_file)
            .map_err(|e| WscdError::Plugin(format!("the softkey plugin: {e}")))?;
        let plugin = Arc::new(plugin);
        let mut manager = WscdManager::new(Default::default());
        manager.register_plugin(plugin.clone());
        Ok(Self {
            manager: tokio::sync::Mutex::new(manager),
            plugin,
        })
    }

    /// Generates a fresh key for `algorithm`, answering its `kid` and public
    /// JWK. An algorithm the softkey plugin cannot make is refused.
    pub async fn generate_key(
        &self,
        algorithm: Algorithm,
    ) -> Result<(String, serde_json::Value), WscdError> {
        let generated = self
            .plugin
            .generate_key(algorithm, &NoneAuth, &NoneProgress)
            .await
            .map_err(|e| WscdError::Plugin(format!("the key generation: {e}")))?;
        Ok((generated.kid.0.clone(), generated.public_key_jwk))
    }

    /// The algorithm the named key was generated for.
    pub async fn key_algorithm(&self, kid: &str) -> Result<Algorithm, WscdError> {
        self.plugin
            .list_keys()
            .await
            .map_err(|e| WscdError::Plugin(format!("the key list: {e}")))?
            .into_iter()
            .find(|k| k.kid.0 == kid)
            .map(|k| k.algorithm)
            .ok_or_else(|| WscdError::UnknownKey(kid.to_owned()))
    }

    /// Signs `data` with the named key, in the key's own algorithm (the raw
    /// `r || s` for ECDSA).
    pub async fn sign(&self, kid: &str, data: &[u8]) -> Result<Vec<u8>, WscdError> {
        let algorithm = self.key_algorithm(kid).await?;
        let manager = self.manager.lock().await;
        let signature = manager
            .sign(
                &KeyId(kid.to_owned()),
                data,
                algorithm,
                &NoneAuth,
                &NoneProgress,
            )
            .await
            .map_err(|e| WscdError::Plugin(format!("the sign: {e}")))?;
        Ok(signature.0)
    }

    /// The public JWK of the named key.
    pub async fn public_jwk(&self, kid: &str) -> Result<serde_json::Value, WscdError> {
        self.plugin
            .export_public_key(&KeyId(kid.to_owned()))
            .await
            .map_err(|e| WscdError::Plugin(format!("the public JWK: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_key_generates_and_signs() {
        let dir = tempfile::tempdir().expect("dir");
        let wscd = Wscd::softkey(dir.path().join("keys.json")).expect("wscd");
        let (kid, jwk) = wscd.generate_key(Algorithm::ES256).await.expect("generate");
        assert!(!kid.is_empty());
        assert_eq!(jwk.get("kty").and_then(|v| v.as_str()), Some("EC"));
        let signature = wscd.sign(&kid, b"hello").await.expect("sign");
        assert!(!signature.is_empty(), "the signature comes back");
        let public = wscd.public_jwk(&kid).await.expect("public jwk");
        assert_eq!(public.get("kty").and_then(|v| v.as_str()), Some("EC"));
    }

    #[tokio::test]
    async fn each_key_keeps_the_algorithm_it_was_generated_for() {
        let dir = tempfile::tempdir().expect("dir");
        let wscd = Wscd::softkey(dir.path().join("keys.json")).expect("wscd");
        let (es256, _) = wscd.generate_key(Algorithm::ES256).await.expect("es256");
        let (es384, jwk) = wscd.generate_key(Algorithm::ES384).await.expect("es384");
        assert_eq!(jwk.get("crv").and_then(|v| v.as_str()), Some("P-384"));
        assert_eq!(
            wscd.key_algorithm(&es256).await.expect("alg"),
            Algorithm::ES256
        );
        assert_eq!(
            wscd.key_algorithm(&es384).await.expect("alg"),
            Algorithm::ES384
        );
        assert_eq!(wscd.sign(&es256, b"hello").await.expect("sign").len(), 64);
        assert_eq!(wscd.sign(&es384, b"hello").await.expect("sign").len(), 96);
    }

    #[tokio::test]
    async fn an_unknown_key_has_no_algorithm() {
        let dir = tempfile::tempdir().expect("dir");
        let wscd = Wscd::softkey(dir.path().join("keys.json")).expect("wscd");
        assert!(matches!(
            wscd.key_algorithm("nope").await,
            Err(WscdError::UnknownKey(_))
        ));
    }
}
