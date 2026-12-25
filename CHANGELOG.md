# Changelog

Notable changes to the headless holder. This project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- Initial extraction of the headless holder from
  [`siros-wallet-core`](https://github.com/sirosfoundation/siros-wallet-core)
  (`crates/engine-adapter-headless`) into its own repository. The engine
  crates it builds on are consumed as git dependencies pinned to one
  `siros-wallet-core` revision.
- **Auto-present responder** (`HOLDER_AUTO_PRESENT`): polls a joined WMP
  group's mailbox for a presentation-request link and drives the holder's
  present path against it, with no human — the agent-triggered M2M present.
  Off by default; gated by `HOLDER_AUTO_PRESENT_SENDERS` when set.
- **Push presentation** (`POST /present/push`): a wallet-initiated
  presentation with no verifier request object (NO BU3 scenario 2b, Annex 3's
  assertion model). The holder self-generates the nonce, key-binds its stored
  SD-JWT credentials to `(verifier audience, nonce)`, and delivers the
  `vp_token` to the verifier (`application/oid4vp-push+json`). Two transports:
  Path A (`verifier_url`) POSTs straight to the verifier's `/verification/push`
  over TLS and returns the sealed receipt from the response (Annex 3's
  synchronous model); Path B delivers over the joined WMP group to the `to`
  recipients (an empty `to` is refused, since §5.1 delivers only to named
  participants). The
  `sd_hash` is computed over the exact bytes the verifier re-hashes on verify
  (the sd-part up to and including its trailing `~`). Fail-closed: the consent
  policy gates it before any signing, an unmatched DCQL query refuses the whole
  push, and a signing failure is a refusal. SD-JWT only for now.
