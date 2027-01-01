# Contributing to `relayx`

Thank you for contributing to `relayx`! This document describes the workspace architecture,
engineering conventions, and mandatory quality gates.

## Workspace Layering Rules

`relayx` is a 15-crate pure-Rust workspace (zero C/OpenSSL dependencies):

1. **Zero-domain leaves**:
   - `relayx-common`: shared time, crypto (MD5/SHA-256/HMAC/PBKDF2/constant-time eq), 5-byte gRPC
     framing, and optional feature-gated `tls` & bounded `http` helpers.
   - `relayx-proto`: zero-copy MQTT 3.1 / 3.1.1 / 5.0 codec & SWAR topic router helpers.
2. **Domain subsystems** (depend on leaves, never on `relayx-core` or `relayx-mgmt`):
   - `relayx-storage`, `relayx-security`, `relayx-rule-engine`, `relayx-bridges`,
     `relayx-gateway`, `relayx-exhook`, `relayx-cluster`, `relayx-operator`.
3. **Broker core & entrypoints**:
   - `relayx-core`: integrates all subsystems via `Weak` callbacks (zero circular `Arc` leaks).
   - `relayx-mgmt`, `relayx-ctl`, `relayx`, `relayx-bench`.

## Mandatory Engineering Standards

- **Zero panics on untrusted input**: Never use `.unwrap()`, `.expect()`, or unchecked indexing on
  network bytes, disk records, or user config.
- **Zero locks across `.await`**: Never hold `std::sync`, `parking_lot`, or `DashMap` guards across
  an `.await` point (enforced by workspace `clippy::await_holding_lock = "deny"`).
- **Sound `unsafe` discipline**: Every `unsafe fn` must document `# Safety`, and every `unsafe`
  block must carry an explicit `// SAFETY:` justification (`unsafe_op_in_unsafe_fn = "warn"`).
- **Lean hot path**: Guard optional subsystems (cluster forwarding, rule engine, bridges, ExHook,
  rate limiter, tracing) behind lock-free atomic checks so single-node fast paths stay zero-overhead.
- **Workspace dependencies & lints**: Hoist shared dependencies to root `[workspace.dependencies]`
  and inherit `[lints] workspace = true` in every crate.

## Local Verification Gates

Run all five checks before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace
cargo build --release --workspace
```

Changes to optional dependencies also run through the `lean-edge` CI job.
The [Cargo feature profiles](README.md#cargo-feature-profiles) default to `full`.
Check the lean binary with `cargo tree -p relayx --no-default-features --edges normal`.
Use `-p relayx` to avoid enabling features through other workspace members.
To test forwarding, run `cargo check -p relayx --no-default-features --features wasm,grpc,ocpp`.
The storage features `lsm` and `multi-raft-ds` have separate opt-in checks.
