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
  `/keys/generate`, `/keys/sign`, `/store/credentials`, `/join`, `/present`,
  `/flows/{id}/events`.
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
