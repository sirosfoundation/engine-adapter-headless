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
    /// Whether to answer presentation requests (`HOLDER_AUTO_PRESENT` truthy).
    pub enabled: bool,
    /// Whether to run MLS group auto-distribution (`HOLDER_MLS_AUTO` truthy):
    /// announce this holder's KeyPackage, and (as coordinator) add announcers
    /// and process incoming `wmp.mls.group.*` control messages (spec §3), so
    /// group formation needs no manual KeyPackage/Welcome ferry.
    pub mls_auto: bool,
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
            mls_auto: env_truthy("HOLDER_MLS_AUTO"),
            poll_interval: Duration::from_secs(secs),
            trusted_senders,
        }
    }
}

/// Spawn the responder if `HOLDER_AUTO_PRESENT` is set. A no-op otherwise.
pub fn spawn(api: Api) {
    let config = ResponderConfig::from_env();
    if !config.enabled && !config.mls_auto {
        eprintln!(
            "headless-holder: responder loop is off (set HOLDER_AUTO_PRESENT and/or HOLDER_MLS_AUTO)"
        );
        return;
    }
    eprintln!(
        "headless-holder: responder loop on (poll {}s; auto-present {}, mls-auto {}, {} trusted sender(s))",
        config.poll_interval.as_secs(),
        config.enabled,
        config.mls_auto,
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
    // The group's address for the receipt's `to` (the invite's group session).
    let group_id = joined
        .get("group_id")
        .and_then(|v| v.as_str())
        .ok_or("joined state carries no group id")?;

    // Auto-distribution: announce this holder's KeyPackage once, so a group
    // coordinator can add it without a manual ferry. Only while not yet in an
    // MLS group; a holder that creates its own group never reaches this.
    if config.mls_auto {
        let announce = {
            let no_group = api.mls_group.lock().await.is_none();
            let mut announced = api.mls_announced.lock().await;
            if no_group && !*announced {
                *announced = true;
                true
            } else {
                false
            }
        };
        if announce {
            match api.mls_announce_keypackage(client, backend, session_id, group_id).await {
                Ok(()) => eprintln!("[mls-auto] announced keypackage (proactive)"),
                Err(err) => eprintln!("[mls-auto] proactive announce: {err}"),
            }
        }
    }

    let messages = api.wmp_poll_on(client, backend, session_id).await?;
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

        // Never answer our own echoes (same participant or same session).
        if crate::api::is_own_echo(message, &api.participant_id, session_id) {
            continue;
        }
        // MLS group-lifecycle control messages (spec §3) drive auto-distribution.
        // A handled control message is not a presentation request.
        if config.mls_auto {
            match api
                .handle_mls_control(client, backend, session_id, group_id, message)
                .await
            {
                Ok(true) => continue,
                Ok(false) => {}
                Err(err) => {
                    eprintln!("[mls-auto] control: {err}");
                    continue;
                }
            }
        }
        // Past here is presentation handling, which only runs when enabled.
        if !config.enabled {
            continue;
        }
        let params = message.get("params");
        let sender = params
            .and_then(|p| p.get("wmp"))
            .and_then(|w| w.get("sender"))
            .and_then(|v| v.as_str())
            .unwrap_or_default();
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
                let message = crate::api::OutgoingMessage {
                    to: &[group_id],
                    in_reply_to: Some(id),
                    content_type: "text/plain",
                    text: &receipt,
                };
                if let Err(err) = api.wmp_deliver_on(client, backend, session_id, &message).await {
                    eprintln!("[auto-present] receipt not delivered: {err}");
                }
            }
            Err(err) => {
                eprintln!("[auto-present] present failed: {}", err.1);
                let message = crate::api::OutgoingMessage {
                    to: &[group_id],
                    in_reply_to: Some(id),
                    content_type: "text/plain",
                    text: "could not present the requested credential",
                };
                let _ = api.wmp_deliver_on(client, backend, session_id, &message).await;
            }
        }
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