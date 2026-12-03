# RAG-Rust

RAG-Rust is a Rust implementation of the RAG-Mesh contracts for hybrid retrieval, streamed events, and governed audit. The goal is to use the same application and contracts across local development, on-premises Kubernetes, and managed cloud Kubernetes. Adapters handle provider-specific identity, storage, search, and model integration.

[Migration plan and test map](docs/MIGRATION_PLAN.md) · [Development and release governance](RELEASING.md)

The in-process `retrieval::MemoryStore` indexes pre-redacted chunks, ranks them by distinct shared terms, and enforces document-count and result limits. It preserves complete privacy tokens for matching and supports removal by chunk ID. The tokenizer uses Rust Unicode character properties. Cross-runtime Unicode parity, HTTP ingress, and provider adapters are tracked in the migration plan.

`ingestion::ingest_chunks` accepts pre-redacted chunks and makes them searchable after a metadata-only audit acknowledgement. A failed audit preserves the store and attempts to record failure evidence. `ingestion::MemoryIngestionAudit` retains bounded audit evidence for offline development.

`ingestion::ingest_document` splits pre-redacted documents before passing them through the same audit gate. It uses whitespace-aware windows with an 800-character limit and up to 120 characters of overlap. A complete privacy token stays in one chunk. Raw request size validation belongs at ingress before redaction expands tokens.

The Rust build and the original RAG-Mesh reference tests are independent GitHub Actions jobs. The reference job uses a pinned upstream commit and installs its hash-locked test requirements.

Run the same Rust checks locally with [rustup](https://rustup.rs/) installed.

```sh
cargo fmt --all -- --check
cargo clippy --locked --offline --all-targets --all-features -- -D warnings
cargo test --locked --offline --all-features
cargo build --locked --offline --release
```
