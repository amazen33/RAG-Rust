# RAG-Rust

RAG-Rust is a Rust implementation of the RAG-Mesh contracts for hybrid retrieval, streamed events, and governed audit. The goal is to use the same application and contracts across local development, on-premises Kubernetes, and managed cloud Kubernetes. Adapters handle provider-specific identity, storage, search, and model integration.

[Migration plan and test map](docs/MIGRATION_PLAN.md) · [Development and release governance](RELEASING.md)

The starter crate implements the `/ask` `top_k` value and its bounds. The Rust build and the original RAG-Mesh reference tests are independent GitHub Actions jobs. The reference job uses a pinned upstream commit and installs its hash-locked test requirements.

Run the same Rust checks locally with [rustup](https://rustup.rs/) installed.

```sh
cargo fmt --all -- --check
cargo clippy --locked --offline --all-targets --all-features -- -D warnings
cargo test --locked --offline --all-features
cargo build --locked --offline --release
```
