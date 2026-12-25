# engine-adapter-headless

[![CI](https://github.com/sirosfoundation/engine-adapter-headless/actions/workflows/ci.yml/badge.svg)](https://github.com/sirosfoundation/engine-adapter-headless/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sirosfoundation/engine-adapter-headless/badge)](https://scorecard.dev/viewer/?uri=github.com/sirosfoundation/engine-adapter-headless)
[![License: BSD-2-Clause](https://img.shields.io/badge/License-BSD--2--Clause-blue.svg)](LICENSE)

The **headless holder**: the SIROS wallet engine with policy and a WSCD in
place of a screen — the organization's credential custodian for the business
wallet. It embeds `engine-core`, seals its store, holds keys in a softkey
WSCD, answers the engine's consent ask from a policy (a PDP), and joins a WMP
relay — so an agent or service issues and presents credentials with no human
and no UI.

This is the standalone home of what was `crates/engine-adapter-headless` in
[`siros-wallet-core`](https://github.com/sirosfoundation/siros-wallet-core).
The engine crates it builds on stay there and are consumed here as **git
dependencies** pinned to one `siros-wallet-core` revision (see `Cargo.toml`).

## What it exposes

Two listeners, both configured from `HOLDER_*` env vars:

- **Admin / presenter API** (`HOLDER_API_ADDR`, bearer-authed): `/status`,
  `/keys/generate`, `/keys/sign`, `/store/credentials`, `/join`, `/issue`,
  `/present`, `/present/push`, `/flows/{id}/events`.
- **WMP surface** (`HOLDER_LISTEN_ADDR`): the engine's peer endpoint.

Everything fails closed: an unconfigured policy refuses every disclosure, an
unheld key refuses every sign, and no ask is ever answered by a silent yes.

## Configuration (env)

| Var | Meaning | Default |
| --- | --- | --- |
| `HOLDER_LISTEN_ADDR` | WMP surface bind | `0.0.0.0:8780` |
| `HOLDER_API_ADDR` | admin/presenter API bind | `127.0.0.1:8781` |
| `HOLDER_ADMIN_AUTH_KEY` | base64url HS256 key for admin tokens (empty disables the admin API) | — |
| `HOLDER_ADMIN_AUDIENCE` | admin token audience | `siros-headless-holder-admin` |
| `HOLDER_STORE_PATH` | sealed store path | `/data/holder/store.json` |
| `HOLDER_WSCD_PATH` | WSCD key file | `/data/holder/wscd-keys.json` |
| `HOLDER_SEAL_PATH` | sealing key file | `<store>.seal` |
| `HOLDER_PDP_URL` | consent policy `/v1/evaluate` (empty = fail-closed) | — |
| `HOLDER_PDP_TOKEN` | consent policy bearer | — |
| `ENGINE_PDP_URL` | the engine's verifier-trust PDP | — |
| `HOLDER_PARTICIPANT_ID` | the id the holder presents as | — |
| `HOLDER_AUTO_PRESENT` | run the auto-present responder (truthy = on) | off |
| `HOLDER_AUTO_PRESENT_SENDERS` | comma list of sender ids to answer (empty = any; set = fail-closed) | — |
| `HOLDER_AUTO_PRESENT_POLL_SECS` | mailbox poll interval | `3` |

## Agent-triggered present (the auto-present responder)

With `HOLDER_AUTO_PRESENT` set, the holder becomes an M2M wallet an agent
drives over a WMP group (e.g. a [`wmp-mcp`](https://github.com/sirosfoundation/wmp-mcp)
group):

1. The holder `/join`s the group (an invitation from the agent).
2. The agent sends a presentation request into the group as a message — the
   same `openid4vp://…?…request_uri=…` deep link a verifier's QR carries.
3. The responder polls the group mailbox (`wmp.message.poll`), finds the
   link, and drives the holder's own present path against its `request_uri`
   — the match, the policy consent, the KB-JWT from the WSCD, the vp_token to
   the verifier — with no human. It posts a short receipt back.

It never answers its own echoes, and with `HOLDER_AUTO_PRESENT_SENDERS` set it
answers only those senders (fail-closed). It is the headless counterpart of
the browser wallet's receive-and-present behaviour.

## Issuance (`POST /issue`)

Redeem a credential offer autonomously. The body carries `credential_offer` —
the `openid-credential-offer://…` deep link the issuer minted (by value, or a
`credential_offer_uri` reference) — and the holder runs the engine's `oid4vci`
flow in-process: the pre-authorized token exchange, a WSCD-bound proof (`cnf`
bound to a freshly minted WSCD key named to the flow as `reissuance_kid`), then
it reads the issued credential from the flow's `wmp.flow.complete` event and
persists it to the sealed store bound to that key. The response carries the
`binding_kid` and the `stored` records; `/store/credentials` then lists them.
Because `cnf` is bound to a WSCD key the holder holds, the credential is
immediately usable by `/present/push`.

```bash
curl -s "$HOLDER_API_ADDR/issue" -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"credential_offer":"openid-credential-offer://?credential_offer=…"}'
```

## Push presentation (`POST /present/push`)

`/present` answers a verifier's OpenID4VP request (`request_uri`). `/present/push`
is the opposite direction the NO BU3 scenario 2b M2M flow asks for (Annex 3's
*assertion model*): a **wallet-initiated** presentation with **no verifier
request object**. The holder self-generates the nonce, key-binds its stored
credentials to `(verifier audience, nonce)`, and delivers the `vp_token` over
the joined WMP group — the verifier accepts it under its `caller_nonce` /
CS-15 §5.6 assertion model.

Two transports. **Path A (Annex 3, synchronous direct)** — POST straight to the
verifier's `/verification/push` over TLS and get the sealed receipt back in the
response:

```sh
curl -s "$HOLDER_API_ADDR/present/push" -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"verifier":"x509_san_dns:verifier.example.test",
       "verifier_url":"https://verifier.example.test/verification/push"}'
```

**Path B (WMP group)** — deliver over the joined group to named recipients:

```sh
curl -s "$HOLDER_API_ADDR/present/push" -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"verifier":"x509_san_dns:verifier.example.test","to":["<verifier WMP id>"]}'
```

Request body: `verifier` (required — the presentation audience); `verifier_url`
(Path A — the verifier's `/verification/push` URL; when set, the holder POSTs
there and returns the sealed receipt, no group needed); `to` (Path B — the WMP
recipients; §5.1 requires each to name a session participant, and an empty list
is refused); `nonce` (optional — self-generated when absent); `dcql_query`
(optional — defaults to every SD-JWT credential in the store, each under a query
id derived from its type). The pushed assertion is `{ type: "oid4vp.push",
audience, nonce, dcql_query, vp_token }`, content-type
`application/oid4vp-push+json` — posted directly (Path A) or carried in a
`wmp.message.deliver` to `to` (Path B).

Fail-closed: the consent policy gates the push **before any signing**; a DCQL
query no stored credential satisfies refuses the whole push; a signing failure
is a refusal, never an unbound presentation. SD-JWT only for now (mdoc push
needs a per-request DeviceAuth — not yet supported, in parity with the
verifier's responder). The holder must have `/join`ed a group first.

## Build & run

First build generates `Cargo.lock` (the engine crates are fetched from
github.com):

```sh
cargo generate-lockfile      # commit the resulting Cargo.lock
cargo build
cargo test
make check                   # fmt + clippy + test, what CI runs
cargo run                    # reads HOLDER_* from the environment
```

## Container

```sh
docker build -t sirosfoundation/headless-holder .
```

A static (musl) binary in a `FROM scratch` image; the holder runs as uid
65532 and persists under `/data/holder` (mount a volume).

## Dependency bumps

The engine crates (`engine-core`, `engine-ports`, `engine-adapter-server`,
`wmp-core`, `siros-sdjwt`, `siros-dcql`, `siros-codec`,
`siros-transaction-data`, `siros-oid4vp`) are git deps on one
`siros-wallet-core` `rev`. Bump them **all together** to a newer rev — never
to differing revs, or two copies of the engine link at once.
