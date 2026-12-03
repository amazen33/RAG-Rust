# Changelog

## [Unreleased]

### Added

- RAG-Mesh migration plan, platform acceptance criteria, and test coverage map.
- Locked Rust build and test checks alongside RAG-Mesh's pinned reference suite, with actions pinned to Node 24 releases.
- A checked `top_k` value for the first retrieval contract tests.
- Bounded in-memory retrieval with term ranking, privacy-token matching, eviction, and removal by chunk ID.
- Audited offline ingestion that preserves the retrieval store when an audit write fails.
- Native document chunking with character-based limits, overlap, and complete privacy-token preservation.
- Cargo registry checks for exact locked sources, SHA-256 checksums, and the 14-day publication cutoff.
- Exact owner licence decisions and bundled notice verification for locked crate archives.
- Cargo advisory admission with pinned OSV scans, CISA KEV matching, and first-seen evidence.
