// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Audience-checked, short-lived bearer authorization for the holder's admin
//! API. The public WMP listener has its own authentication and never shares
//! this router or credential.

use axum::http::{HeaderMap, StatusCode};

/// The default token audience for this holder's administrative API.
pub const DEFAULT_ADMIN_AUDIENCE: &str = "siros-headless-holder-admin";

/// One independently authorized administrative capability.
#[derive(Clone, Copy)]
pub enum AdminScope {
    Read,
    Write,
    Sign,
    Join,
    Present,
    Send,
    Recv,
}

impl AdminScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Sign => "sign",
            Self::Join => "join",
            Self::Present => "present",
            Self::Send => "send",
            Self::Recv => "recv",
        }
    }
}

/// The verifier for the admin API's HS256 bearer tokens. The symmetric key is
/// provisioned out of band; a missing or short key refuses holder startup.
pub struct AdminAuth {
    keys: jose_rs::jwk::JwkSet,
    audience: String,
}

impl AdminAuth {
    pub fn new(encoded_key: &str, audience: &str) -> Result<Self, String> {
        let key = siros_codec::base64url::decode(encoded_key)
            .map_err(|error| format!("HOLDER_ADMIN_AUTH_KEY is not base64url: {error}"))?;
        if key.len() < 32 {
            return Err("HOLDER_ADMIN_AUTH_KEY must contain at least 32 bytes".to_owned());
        }
        if audience.is_empty() {
            return Err("HOLDER_ADMIN_AUDIENCE must not be empty".to_owned());
        }
        let keys = serde_json::json!({
            "keys": [{
                "kty": "oct",
                "k": siros_codec::base64url::encode(&key).into_string(),
                "alg": "HS256",
                "use": "sig",
                "kid": "headless-holder-admin",
            }]
        })
        .to_string();
        let keys = jose_rs::jwk::JwkSet::from_json(&keys)
            .map_err(|error| format!("the admin authorization key does not parse: {error}"))?;
        Ok(Self {
            keys,
            audience: audience.to_owned(),
        })
    }

    /// A disabled admin API: an empty key set, so every token verification
    /// fails and every administrative request is refused (fail closed). Used
    /// when no admin key is provisioned — the holder still boots and serves
    /// its public WMP surface, but the admin API cannot be used until a key
    /// is configured. This is deliberately NOT a boot failure: a deployment
    /// that only needs the public surface must not be bricked by a missing
    /// admin key, and an empty key set is itself the security guarantee.
    pub fn disabled(audience: &str) -> Self {
        Self {
            keys: jose_rs::jwk::JwkSet { keys: Vec::new() },
            audience: audience.to_owned(),
        }
    }

    /// RFC 6750 bearer authentication plus RFC 7519 `aud`/`exp` and OAuth
    /// scope authorization. A token may hold several scopes, but each admin
    /// route names exactly one required capability.
    pub fn authorize(&self, headers: &HeaderMap, scope: AdminScope) -> Result<(), StatusCode> {
        let token = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let validation = jose_rs::jwt::Validation::new()
            .with_allowed_algorithms(vec![jose_rs::JwsAlgorithm::HS256])
            .with_audience(&self.audience);
        let claims = jose_rs::jwt::decode_with_jwkset(&self.keys, token, &validation)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let claims = claims.to_json_vec().map_err(|_| StatusCode::UNAUTHORIZED)?;
        let claims: serde_json::Value =
            serde_json::from_slice(&claims).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| StatusCode::UNAUTHORIZED)?
            .as_secs() as i64;
        let expires = claims
            .get("exp")
            .and_then(serde_json::Value::as_i64)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        // Administrative tokens are deliberately short-lived. Requiring an
        // explicit upper bound avoids accepting a correctly signed token that
        // was provisioned as a permanent credential.
        if expires <= now || expires > now + 300 {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let scopes = claims
            .get("scope")
            .and_then(serde_json::Value::as_str)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if !scopes
            .split_ascii_whitespace()
            .any(|granted| granted == scope.as_str())
        {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(())
    }
}
