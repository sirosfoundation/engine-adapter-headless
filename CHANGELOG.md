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
