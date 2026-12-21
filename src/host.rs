// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The headless holder's Host: the engine's asks answered by policy, the
//! store, and the WSCD — the design's "policy and an HSM in place of a
//! screen" (the headless design §4–§6, the first milestone).
//!
//! Every ask is fail-closed: no human answers, so an unconfigured or
//! unreachable decision is a refusal, never a silent yes.

use std::sync::Arc;

use serde_json::Value;

use siros_dcql::{ClaimPath, DcqlQuery, QueryId};
use siros_oid4vp::{ResponseMode, TransactionDataItem};
use siros_sdjwt::SdJwt;
use siros_sdjwt::{Audience, KbNonce, NumericDate};
use siros_transaction_data::{Amr, Binding, Entry, EntryPosition, Jti, KbJwtInputs, Rulebook};

use engine_ports::{
    AttestationParams, AttestationResult, ConsentParams, ConsentResult, DpopProofParams,
    DpopProofResult, Host, HostError, MatchParams, MatchResult, SignParams, SignResult,
    SigningKeyParams, SigningKeyResult, VpParams, VpResult, VpSelection,
};

use crate::policy::ConsentPolicy;
use crate::store::SealedStore;
use crate::wscd::Wscd;
use siros_wscd_manager::Algorithm;

/// The JWS algorithm a WSCD key signs a holder JWT with; an algorithm without one is refused.
fn jws_algorithm(
    algorithm: Algorithm,
) -> Result<siros_codec::signature::SignatureAlgorithm, HostError> {
    match algorithm {
        Algorithm::ES256 => Ok(siros_codec::signature::SignatureAlgorithm::Es256),
        Algorithm::ES384 => Ok(siros_codec::signature::SignatureAlgorithm::Es384),
        other => Err(HostError::Cannot(format!(
            "the headless holder signs no {} holder JWT",
            other.as_str()
        ))),
    }
}

/// The engine asks this host to sign with the named key; the WSCD signs,
/// the private key never leaves it.
pub struct HeadlessHost {
    store: Arc<SealedStore>,
    wscd: Arc<Wscd>,
    policy: Arc<ConsentPolicy>,
    /// The standing amr policy (EC TS12 v1.0.1 §3.6): the authentication
    /// factors the deployment's custody and policy posture actually back,
    /// which a TS12 presentation claims in its KB-JWT. The consent's PDP
    /// answers a boolean permit, never the factors (the headless design
    /// §4.1: policy answers what policy can), so the factors are the
    /// deployment's own declaration at load. `None` — unconfigured —
    /// refuses every TS12 presentation: a factor the holder cannot back
    /// is never claimed (fail-closed, the design's own rule).
    amr: Option<Amr>,
}

impl HeadlessHost {
    pub fn new(store: Arc<SealedStore>, wscd: Arc<Wscd>, policy: Arc<ConsentPolicy>) -> Self {
        Self::with_amr(store, wscd, policy, None)
    }

    /// The host whose TS12 presentations claim the standing factors
    /// `amr` (EC TS12 v1.0.1 §3.6: at least two authentication
    /// categories — [`Amr::new`] refuses fewer at construction, so a
    /// one-factor policy is a load error, never a runtime surprise).
    pub fn with_amr(
        store: Arc<SealedStore>,
        wscd: Arc<Wscd>,
        policy: Arc<ConsentPolicy>,
        amr: Option<Amr>,
    ) -> Self {
        Self {
            store,
            wscd,
            policy,
            amr,
        }
    }
}

#[async_trait::async_trait]
impl Host for HeadlessHost {
    fn progress(&self, flow_id: &str, step: &str, detail: Option<String>) {
        if let Some(detail) = detail {
            eprintln!("headless-holder: flow {flow_id} step {step}: {detail}");
        } else {
            eprintln!("headless-holder: flow {flow_id} step {step}");
        }
    }

    async fn request_sign(&self, params: SignParams) -> Result<SignResult, HostError> {
        let kid = params.key_id.as_deref().unwrap_or_default();
        let signature = self
            .wscd
            .sign(kid, &params.to_sign)
            .await
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        Ok(SignResult { signature })
    }

    async fn request_signing_key(
        &self,
        params: SigningKeyParams,
    ) -> Result<SigningKeyResult, HostError> {
        // The key must be of the algorithm the engine asked for: another algorithm is refused,
        // never answered with a key of a different curve.
        let kid = params.key_id.as_deref().unwrap_or_default();
        let requested = Algorithm::from_name(&params.algorithm).ok_or_else(|| {
            HostError::Cannot(format!("unknown key algorithm {}", params.algorithm))
        })?;
        let held = self
            .wscd
            .key_algorithm(kid)
            .await
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        if held != requested {
            return Err(HostError::Cannot(format!(
                "the headless WSCD holds no {} key {kid} (it is {})",
                params.algorithm,
                held.as_str()
            )));
        }
        let jwk = self
            .wscd
            .public_jwk(kid)
            .await
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        Ok(SigningKeyResult { jwk })
    }

    async fn request_match(&self, params: MatchParams) -> Result<MatchResult, HostError> {
        // The store's own filter: format, then the query's vct_values (the
        // ebw-oid round's query names the vct; a full DCQL filter is the
        // matcher-integration follow-up).
        let records = self
            .store
            .list()
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        // The DCQL's FIRST credential query: the format, the id and the
        // vct_values live at credentials[0] (OpenID4VP 1.0 §6.1), not at
        // the document's top level — the top-level reads silently no-op'd
        // the vct filter and, worse, the selection never named the query's
        // id, so the engine's required-query check (§6.4.2) answered
        // no_matching_credential on EVERY DCQL present regardless of the
        // stored strings (the round's four refused runs, 2026-12-04 —
        // the query id was the constant, the store theories the
        // partials).
        let query = params.dcql_query.as_ref();
        let first = query
            .and_then(|q| q.get("credentials"))
            .and_then(|c| c.as_array())
            .and_then(|c| c.first());
        let query_id = first
            .and_then(|c| c.get("id"))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned();
        let want_format = first
            .and_then(|c| c.get("format"))
            .and_then(|v| v.as_str())
            .unwrap_or("dc+sd-jwt");
        let vct_values: Vec<String> = first
            .and_then(|c| c.get("meta"))
            .and_then(|m| m.get("vct_values"))
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let matched: Vec<_> = records
            .into_iter()
            .filter(|r| r.format == want_format)
            .filter(|r| vct_values.is_empty() || vct_values.contains(&r.credential_type))
            .collect();
        // The first match — the holder's own deterministic pick (the
        // design §4: no human chooses; the round's single-credential
        // store makes the choice trivially).
        let selection = match matched.into_iter().next() {
            Some(record) => vec![VpSelection {
                // §6.4.2: the answer names the query it satisfies — the
                // engine's required-query check reads exactly this.
                credential_query_id: query_id.clone(),
                credential_id: record.id,
                disclosed_claims: Vec::new(), // the vp step reads the query itself
            }],
            None => Vec::new(),
        };
        Ok(MatchResult {
            selections: selection,
        })
    }

    async fn request_consent(&self, params: ConsentParams) -> Result<ConsentResult, HostError> {
        // The policy decides — AuthZEN to the PDP, fail-closed on any
        // error or refusal (the design §5: SPOCP rules where a human
        // wallet asks its user).
        self.policy.decide_disclosure(&params).await
    }

    async fn request_tx_code(&self, _flow_id: &str) -> Result<String, HostError> {
        // No human types a code; the deployment's secret source is the
        // follow-up. A flow that needs one refuses here, fail-closed.
        Err(HostError::Cannot(
            "the headless holder has no transaction code source".to_owned(),
        ))
    }

    async fn open_authorization(&self, _flow_id: &str, url: &str) -> Result<(), HostError> {
        // No browser. The authorization-code flow's user agent step is the
        // one leg the headless holder cannot walk — the machine grants
        // (pre-authorized, attestation) are the issuance leg's follow-up.
        Err(HostError::Cannot(format!(
            "the headless holder opens no browser (authorization url: {url})"
        )))
    }

    async fn request_vp(&self, params: VpParams) -> Result<VpResult, HostError> {
        // The VP for one selected SD-JWT credential: the disclosures the
        // query's claims select, then the KB-JWT (aud = the client_id,
        // nonce = the request's) signed by the WSCD-held binding key.
        let selection = params
            .selections
            .first()
            .ok_or_else(|| HostError::Cannot("the vp ask selected nothing".to_owned()))?;
        let record = self
            .store
            .get(&selection.credential_id)
            .map_err(|e| HostError::Cannot(e.to_string()))?
            .ok_or_else(|| {
                HostError::Cannot(format!(
                    "the selected credential {} is not in the store",
                    selection.credential_id
                ))
            })?;
        if record.format != "dc+sd-jwt" {
            return Err(HostError::Cannot(format!(
                "the headless presenter speaks dc+sd-jwt (got {})",
                record.format
            )));
        }
        let sd_jwt = SdJwt::parse(&record.credential)
            .map_err(|e| HostError::Cannot(format!("the stored credential does not parse: {e}")))?;

        // The claims the match read from the query: the selection's own
        // disclosed_claims list (each a full DCQL claim path, the same
        // shape the engine gave the match ask).
        let pointers: Vec<ClaimPath> = selection
            .disclosed_claims
            .iter()
            .filter_map(|p| serde_json::from_str::<serde_json::Value>(p).ok())
            .filter_map(|v| ClaimPath::parse(&v).ok())
            .collect();
        let presentation = sd_jwt
            .select(&pointers)
            .map_err(|e| HostError::Cannot(format!("the disclosure selection failed: {e}")))?;
        // The transaction binding (wmp-openid4x §3.2.5; EC TS12 v1.0.1
        // §3.6): the served entries' claims ride the KB. A refusal is
        // the transaction refusal — the engine answers the verifier
        // `invalid_transaction_data` (§2.3), never a presentation that
        // binds nothing; the reason stays on stderr, the operator's
        // only trail (#472: never the wallet's free-form reason to the
        // verifier).
        let extra = match self.transaction_claims(&params, selection) {
            Ok(claims) => claims,
            Err(reason) => {
                eprintln!("headless-holder: the transaction binding refused: {reason}");
                return Ok(VpResult {
                    vp_token: String::new(),
                    refusal: Some(engine_ports::SignRefusal::unsupported_transaction_data()),
                });
            }
        };
        let iat = NumericDate::of(
            now().ok_or_else(|| HostError::Cannot("the clock is unreadable".to_owned()))?,
        )
        .map_err(|_| HostError::Cannot("the clock is before the epoch".to_owned()))?;
        // The KB-JWT is signed in the binding key's own algorithm.
        let key_algorithm = self
            .wscd
            .key_algorithm(&record.binding_kid)
            .await
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        let algorithm = jws_algorithm(key_algorithm)?;
        let binding = presentation
            .key_binding(
                algorithm,
                iat,
                &Audience::new(&params.audience),
                &KbNonce::new(&params.nonce),
                &extra,
            )
            .map_err(|e| HostError::Cannot(format!("the key binding failed: {e}")))?;
        let signature = self
            .wscd
            .sign(&record.binding_kid, binding.signing_input())
            .await
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        let signature = siros_codec::signature::Signature::parse(algorithm, &signature)
            .map_err(|e| HostError::Cannot(format!("the KB signature: {e}")))?;
        let sd_jwt_kb = binding.assemble(&signature);
        Ok(VpResult {
            vp_token: sd_jwt_kb,
            refusal: None,
        })
    }

    async fn request_dpop_proof(
        &self,
        _params: DpopProofParams,
    ) -> Result<DpopProofResult, HostError> {
        Err(HostError::Cannot(
            "the headless holder's client-held DPoP is a follow-up".to_owned(),
        ))
    }

    async fn request_attestation(
        &self,
        _params: AttestationParams,
    ) -> Result<AttestationResult, HostError> {
        Err(HostError::Cannot(
            "the headless holder's wallet-instance attestation is a follow-up".to_owned(),
        ))
    }
}

impl HeadlessHost {
    /// The KB-JWT claims the served transaction data binds (wmp-openid4x
    /// §3.2.5; EC TS12 v1.0.1 §3.6), the binding rule's own
    /// implementation ([`Binding::kb_jwt_claims`] — linked, never copied):
    ///
    /// - No entries: none — the standard KB, unchanged (the verifier's
    ///   own check refuses a KB that carries hashes it did not serve,
    ///   the inverse of the no-binding refusal: the composition holds
    ///   both ways).
    /// - Entries: the claims of the entry the presented credential takes
    ///   — the FIRST in the verifier's order that names its query id
    ///   (PaSO Core §7.4.2's first-match rule) — `transaction_data_hashes`
    ///   over the entry's raw bytes exactly as received (§3.2.5
    ///   requirement 1: hash raw, never a re-serialization),
    ///   `transaction_data_hashes_alg` when the entry carried it
    ///   (OpenID4VP 1.0 B.3.3.1), and, under a TS12 rulebook, §3.6's
    ///   `jti` (fresh from the entropy source — the Authentication
    ///   Code), `response_mode` (the request's own value) and `amr`
    ///   (the standing policy's factors).
    ///
    /// Every failure refuses the ask, and the caller answers the verifier
    /// `invalid_transaction_data` (§2.3, requirement 3: the wallet fails
    /// the sub-flow on an entry it cannot validate, never a presentation
    /// that binds nothing) — the returned reason is the operator's, on
    /// stderr.
    fn transaction_claims(
        &self,
        params: &VpParams,
        selection: &VpSelection,
    ) -> Result<Vec<(String, Value)>, String> {
        if params.transaction_data.is_empty() {
            return Ok(Vec::new());
        }
        // §3.2.5 requirement 2: the wallet decodes and validates each
        // `raw` itself, against the request's own query — the entry
        // parse is the rulebook's (T1), and the ask's entries ride
        // beside the query that admits them.
        let query = params
            .dcql_query
            .as_ref()
            .and_then(|query| DcqlQuery::parse(query).ok())
            .ok_or_else(|| {
                "the ask carries transaction data but no DCQL query to validate it against"
                    .to_owned()
            })?;
        let presented = QueryId::parse(&selection.credential_query_id).map_err(|_| {
            format!(
                "the presented selection names no DCQL query id: {}",
                selection.credential_query_id
            )
        })?;
        let mut taken: Option<Entry> = None;
        for (at, raw) in params.transaction_data.iter().enumerate() {
            let item = TransactionDataItem::new(raw.clone());
            let entry = Entry::parse(EntryPosition::new(at), &item, &query)
                .map_err(|refusal| format!("the entry at {at}: {refusal}"))?;
            if taken.is_none() && entry.names(&presented) {
                taken = Some(entry);
            }
        }
        let entry = taken.ok_or_else(|| {
            format!(
                "no served entry names the presented query {} — nothing to bind",
                selection.credential_query_id
            )
        })?;
        let claims =
            Binding::new(&entry, Rulebook::of_type(entry.type_id())).kb_jwt_claims(|| {
                // §3.6's REQUIRED claims, asked for only under a TS12
                // rulebook (the binding rule calls this closure there
                // and only there).
                let mut random = [0u8; 16];
                jti_entropy(&mut random)
                    .ok_or_else(|| "the entropy source is unreadable".to_owned())?;
                let response_mode = params
                .verified_request
                .as_ref()
                .and_then(|request| ResponseMode::named(&request.response_mode))
                .ok_or_else(|| {
                    "the request's response_mode is absent or unknown (EC TS12 §3.6 requires it)"
                        .to_owned()
                })?;
                let amr = self.amr.clone().ok_or_else(|| {
                "no standing amr policy is configured — the holder claims no factor it cannot back"
                    .to_owned()
            })?;
                Ok::<siros_transaction_data::KbJwtInputs, String>(KbJwtInputs::new(
                    Jti::new(random),
                    response_mode,
                    amr,
                ))
            })?;
        Ok(claims)
    }
}

/// 16 fresh bytes from the operating system's entropy source — the
/// KB-JWT's `jti`, EC TS12 v1.0.1 §3.6's fresh random Authentication Code
/// (RFC 7519 §4.1.7). An unreadable source refuses the sign (never a
/// zeroed `jti` — a fresh value the wallet cannot back is worse than
/// none).
fn jti_entropy(bytes: &mut [u8; 16]) -> Option<()> {
    use std::io::Read as _;
    let file = std::fs::File::open("/dev/urandom").ok()?;
    let mut file = file;
    file.read_exact(bytes).ok()
}

/// The standing amr policy's configuration text (EC TS12 v1.0.1 §3.6):
/// comma-separated `category:method` pairs naming the factors the
/// deployment's custody and policy posture back —
/// `possession:key_in_remote_wscd,knowledge:pin_6_or_more_digits`. The
/// methods are §3.6's own registry, one `category:method` per factor.
///
/// The empty text is the unconfigured state ([`None`]): no TS12
/// presentation claims factors the holder cannot back. Any other text
/// parses at LOAD — an unknown category or method, or factors covering
/// fewer than §3.6's two categories, refuses the boot (the headless
/// design §4.4: a config error is a load error, never a runtime
/// surprise).
///
/// # Errors
///
/// The reason the text is no amr policy.
pub fn parse_amr_factors(text: &str) -> Result<Option<Amr>, String> {
    use siros_transaction_data::{Factor, Inherence, Knowledge, Possession};
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let factors = text
        .split(',')
        .map(|factor| {
            let factor = factor.trim();
            let (category, method) = factor
                .split_once(':')
                .ok_or_else(|| format!("the amr factor {factor:?} is no `category:method` pair"))?;
            match (category, method) {
                ("knowledge", "pin_less_than_6_digits") => {
                    Ok(Factor::Knowledge(Knowledge::PinLessThan6Digits))
                }
                ("knowledge", "pin_6_or_more_digits") => {
                    Ok(Factor::Knowledge(Knowledge::Pin6OrMoreDigits))
                }
                ("knowledge", "passphrase_less_than_8_chars") => {
                    Ok(Factor::Knowledge(Knowledge::PassphraseLessThan8Chars))
                }
                ("knowledge", "passphrase_8_to_11_chars") => {
                    Ok(Factor::Knowledge(Knowledge::Passphrase8To11Chars))
                }
                ("knowledge", "passphrase_12_or_more_chars") => {
                    Ok(Factor::Knowledge(Knowledge::Passphrase12OrMoreChars))
                }
                ("knowledge", "pattern") => Ok(Factor::Knowledge(Knowledge::Pattern)),
                ("knowledge", "other") => Ok(Factor::Knowledge(Knowledge::Other)),
                ("possession", "key_in_remote_wscd") => {
                    Ok(Factor::Possession(Possession::KeyInRemoteWscd))
                }
                ("possession", "key_in_local_external_wscd") => {
                    Ok(Factor::Possession(Possession::KeyInLocalExternalWscd))
                }
                ("possession", "key_in_local_internal_wscd") => {
                    Ok(Factor::Possession(Possession::KeyInLocalInternalWscd))
                }
                ("possession", "key_in_local_native_wscd") => {
                    Ok(Factor::Possession(Possession::KeyInLocalNativeWscd))
                }
                ("possession", "other") => Ok(Factor::Possession(Possession::Other)),
                ("inherence", "fingerprint_device") => {
                    Ok(Factor::Inherence(Inherence::FingerprintDevice))
                }
                ("inherence", "fingerprint_external") => {
                    Ok(Factor::Inherence(Inherence::FingerprintExternal))
                }
                ("inherence", "face_device") => Ok(Factor::Inherence(Inherence::FaceDevice)),
                ("inherence", "face_external") => Ok(Factor::Inherence(Inherence::FaceExternal)),
                ("inherence", "other") => Ok(Factor::Inherence(Inherence::Other)),
                _ => Err(format!(
                    "{category:?}:{method:?} is no factor of EC TS12 v1.0.1 §3.6"
                )),
            }
        })
        .collect::<Result<Vec<_>, String>>()?;
    let amr = Amr::new(factors).map_err(|_| {
        "the amr policy's factors cover fewer than two categories (EC TS12 v1.0.1 §3.6)".to_owned()
    })?;
    Ok(Some(amr))
}

fn now() -> Option<siros_codec::date::DateTime> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    siros_codec::date::DateTime::from_unix(secs)
}
