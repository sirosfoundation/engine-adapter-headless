// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The auto-present responder's link detection — the pure part, tested
//! without a relay. (The poll/present loop needs a live relay + verifier,
//! covered by the live M2M walkthrough, not here.)

use engine_adapter_headless::responder::find_request_uri;

const REQ: &str = "https://sirosid-yitbarek-vc-verifier.fly.dev/verification/request-object?id=b915cc34";

fn openid4vp_link() -> String {
    // request_uri percent-encoded, as a verifier's QR / deep link carries it.
    let encoded = REQ.replace(':', "%3A").replace('/', "%2F").replace('?', "%3F").replace('=', "%3D");
    format!("openid4vp://cb?client_id=x509_san_dns%3Averifier.example&request_uri={encoded}")
}

#[test]
fn extracts_request_uri_from_an_openid4vp_link() {
    assert_eq!(find_request_uri(&openid4vp_link()).as_deref(), Some(REQ));
}

#[test]
fn finds_the_link_among_words_and_trailing_punctuation() {
    let text = format!("Please present your EBWOID: {} — thanks.", openid4vp_link());
    assert_eq!(find_request_uri(&text).as_deref(), Some(REQ));
}

#[test]
fn none_without_a_link() {
    assert_eq!(find_request_uri("hello wallet, are you there?"), None);
}

#[test]
fn none_for_a_credential_offer_link() {
    // A credential offer carries no request_uri — not a presentation request.
    let text = "openid-credential-offer://?credential_offer=%7B%22a%22%3A1%7D";
    assert_eq!(find_request_uri(text), None);
}

#[test]
fn ignores_a_request_uri_that_is_not_http() {
    // Defends the present path: only an http(s) request object is handed on.
    let text = "openid4vp://cb?request_uri=not-a-url";
    assert_eq!(find_request_uri(text), None);
}

#[test]
fn plus_decodes_as_space_but_http_prefix_still_required() {
    // A bare '+' sequence never forms an http(s) URL, so it is ignored.
    assert_eq!(find_request_uri("x?request_uri=a+b+c"), None);
}
