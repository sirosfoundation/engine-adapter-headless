// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The auto-present responder: the headless holder's agent-triggered
//! presentation over a WMP group.
//!
//! After `/join`, the holder is a member of a relay group (e.g. a wmp-mcp
//! group an agent drives). An agent sends a presentation request into the
//! group as a message — the same `openid4vp://…?…request_uri=…` deep link a
//! verifier's QR carries. This responder polls the group's mailbox
//! (`wmp.message.poll`), finds that link in a message, and drives the
//! holder's own present path against it — the machine-to-machine present,
//! with no human and no browser. It then posts a short receipt back.
//!
//! It is the headless counterpart of the browser wallet's
//! `WmpGroupSession`/`flowLinks` receive-and-present behaviour.
//!
//! OFF by default. Enabled with `HOLDER_AUTO_PRESENT`; gate who it answers
//! with `HOLDER_AUTO_PRESENT_SENDERS` (fail-closed when set). The poll
//! transport reuses the join's stored session; the relay origin was already
//! validated at join time.

use std::collections::HashSet;
use std::time::Duration;

use crate::api::Api;

/// The responder's configuration, from the environment.
pub struct ResponderConfig {
    /// Whether to run at all (`HOLDER_AUTO_PRESENT` truthy).
    pub enabled: bool,
    /// How often to poll the group mailbox.
    pub poll_interval: Duration,
    /// The senders whose requests are answered. Empty = answer any member
    /// (still never the holder's own echoes). Non-empty = fail-closed: a
    /// request from a sender not listed is ignored.
    pub trusted_senders: HashSet<String>,
}

fn env_truthy(key: &str) -> bool {
    matches!(
        std::env::var(key).unwrap_or_default().trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

impl ResponderConfig {
    pub fn from_env() -> Self {
        let secs = std::env::var("HOLDER_AUTO_PRESENT_POLL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(3);
        let trusted_senders = std::env::var("HOLDER_AUTO_PRESENT_SENDERS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            enabled: env_truthy("HOLDER_AUTO_PRESENT"),
            poll_interval: Duration::from_secs(secs),
            trusted_senders,
        }
    }
}

/// Spawn the responder if `HOLDER_AUTO_PRESENT` is set. A no-op otherwise.
pub fn spawn(api: Api) {
    let config = ResponderConfig::from_env();
    if !config.enabled {
        eprintln!("headless-holder: auto-present responder is off (set HOLDER_AUTO_PRESENT to enable)");
        return;
    }
    eprintln!(
        "headless-holder: auto-present responder on (poll {}s, {} trusted sender(s))",
        config.poll_interval.as_secs(),
        config.trusted_senders.len()
    );
    tokio::spawn(run(api, config));
}

async fn run(api: Api, config: ResponderConfig) {
    // One client for the whole loop. The relay origin was validated at join;
    // this reuses it by URL (DNS resolves normally).
    let client = match reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(20))
        .build()
    {
        Ok(client) => client,
        Err(err) => {
            eprintln!("[auto-present] the poll client does not build: {err}");
            return;
        }
    };
    // wmp_message_id values already processed (dedupe across polls).
    let mut handled: HashSet<String> = HashSet::new();
    loop {
        tokio::time::sleep(config.poll_interval).await;
        if let Err(err) = tick(&api, &config, &client, &mut handled).await {
            // A transient poll failure (relay down, not joined yet) is normal;
            // log and keep going.
            eprintln!("[auto-present] poll tick: {err}");
        }
    }
}

/// One poll + process cycle. Returns Err only for a poll-level failure.
async fn tick(
    api: &Api,
    config: &ResponderConfig,
    client: &reqwest::Client,
    handled: &mut HashSet<String>,
) -> Result<(), String> {
    // The join's result, if a group is joined: { backend, session }.
    let joined = { api.joined.lock().await.clone() };
    let Some(joined) = joined else { return Ok(()) };
    let backend = joined
        .get("backend")
        .and_then(|v| v.as_str())
        .ok_or("joined state carries no backend url")?;
    let session_id = joined
        .get("session")
        .and_then(|s| s.get("wmp"))
        .and_then(|w| w.get("session_id"))
        .and_then(|v| v.as_str())
        .ok_or("joined session carries no session_id")?;

    let messages = poll(api, client, backend, session_id).await?;
    for message in &messages {
        let Some(id) = message.get("wmp_message_id").and_then(|v| v.as_str()) else {
            continue;
        };
        if handled.contains(id) {
            continue;
        }
        // Mark before acting: one attempt per message, never a retry loop
        // on a request that keeps failing.
        handled.insert(id.to_owned());

        let params = message.get("params");
        let sender = params
            .and_then(|p| p.get("wmp"))
            .and_then(|w| w.get("sender"))
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let msg_session = params
            .and_then(|p| p.get("wmp"))
            .and_then(|w| w.get("session_id"))
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        // Never answer our own echoes.
        if sender == api.participant_id || msg_session == session_id {
            continue;
        }
        // Fail-closed sender gate, when configured.
        if !config.trusted_senders.is_empty() && !config.trusted_senders.contains(sender) {
            continue;
        }
        let text = params
            .and_then(|p| p.get("body"))
            .and_then(|b| b.get("text"))
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let Some(request_uri) = find_request_uri(text) else {
            continue;
        };

        eprintln!("[auto-present] request from {sender} (msg {id}); presenting");
        match api.run_present(&request_uri).await {
            Ok(result) => {
                let flow = result
                    .get("flow_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?");
                eprintln!("[auto-present] presented (flow {flow})");
                let receipt = format!("presented (flow {flow})");
                if let Err(err) =
                    deliver(api, client, backend, session_id, id, &receipt).await
                {
                    eprintln!("[auto-present] receipt not delivered: {err}");
                }
            }
            Err(err) => {
                eprintln!("[auto-present] present failed: {}", err.1);
                let _ = deliver(
                    api,
                    client,
                    backend,
                    session_id,
                    id,
                    "could not present the requested credential",
                )
                .await;
            }
        }
    }
    Ok(())
}

async fn poll(
    api: &Api,
    client: &reqwest::Client,
    backend: &str,
    session_id: &str,
) -> Result<Vec<serde_json::Value>, String> {
    let mut request = client.post(backend).json(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "wmp.message.poll",
        "params": {
            "wmp": {
                "version": wmp_core::version::VERSION,
                "sender": api.participant_id,
                "session_id": session_id,
            }
        },
    }));
    if let Some(token) = &api.relay_token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.map_err(|e| format!("poll send: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("poll answered {}", response.status()));
    }
    let body: serde_json::Value =
        response.json().await.map_err(|e| format!("poll answer unreadable: {e}"))?;
    Ok(body
        .get("result")
        .and_then(|r| r.get("messages"))
        .and_then(|m| m.as_array())
        .cloned()
        .unwrap_or_default())
}

async fn deliver(
    api: &Api,
    client: &reqwest::Client,
    backend: &str,
    session_id: &str,
    in_reply_to: &str,
    text: &str,
) -> Result<(), String> {
    // A notification (no id): the relay fans it to the group.
    let mut request = client.post(backend).json(&serde_json::json!({
        "jsonrpc": "2.0",
        "method": "wmp.message.deliver",
        "params": {
            "wmp": {
                "version": wmp_core::version::VERSION,
                "sender": api.participant_id,
                "session_id": session_id,
            },
            "in_reply_to": in_reply_to,
            "content_type": "text/plain",
            "body": { "text": text },
        },
    }));
    if let Some(token) = &api.relay_token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.map_err(|e| format!("deliver send: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("deliver answered {}", response.status()));
    }
    Ok(())
}

/// The `request_uri` of the first presentation-request link in a message, or
/// None. Mirrors the frontend's `findFlowLink`: scan whitespace-separated
/// tokens for a URL carrying a `request_uri=` query parameter, and return
/// that parameter's (percent-decoded) value. The engine reads `client_id`
/// and the DCQL from the request object it fetches there, so the holder's
/// present needs only this.
pub fn find_request_uri(text: &str) -> Option<String> {
    for raw in text.split_whitespace() {
        // Trailing sentence punctuation is not part of the link.
        let token = raw.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '>', '"', '\'']);
        let Some(idx) = token.find("request_uri=") else {
            continue;
        };
        let after = token.get(idx + "request_uri=".len()..).unwrap_or_default();
        let encoded = after.split('&').next().unwrap_or(after);
        if encoded.is_empty() {
            continue;
        }
        let decoded = percent_decode(encoded);
        if decoded.starts_with("https://") || decoded.starts_with("http://") {
            return Some(decoded);
        }
    }
    None
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Minimal percent-decoding (no extra dependency), panic-free.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&c) = bytes.get(i) {
        if c == b'%' {
            if let (Some(&h), Some(&l)) = (bytes.get(i + 1), bytes.get(i + 2)) {
                if let (Some(hi), Some(lo)) = (hex_val(h), hex_val(l)) {
                    out.push(hi * 16 + lo);
                    i += 3;
                    continue;
                }
            }
        }
        if c == b'+' {
            out.push(b' ');
        } else {
            out.push(c);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
