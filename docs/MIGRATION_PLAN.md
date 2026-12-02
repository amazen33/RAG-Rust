# RAG-Mesh to Rust migration plan

**Status** Proposed · **Baseline** [RAG-Mesh `ecfab552979f`](https://github.com/amazen33/omni-stream-RAG-mesh/tree/ecfab552979f57e18e15b6499eb10a0c61c16eac) · **Architecture and release decisions** Repository owner

## What to preserve

RAG-Mesh combines ingestion and retrieval with event streaming, deterministic payment risk scoring, data redaction, and immutable audit. Its portability comes from a shared application contract with replaceable provider adapters and one Helm workload definition. The Python implementation is the reference for observable behavior. [API guide](https://github.com/amazen33/omni-stream-RAG-mesh/blob/ecfab552979f57e18e15b6499eb10a0c61c16eac/docs/API_AND_CONTRIBUTOR_GUIDE.md) · [Architecture record](https://github.com/amazen33/omni-stream-RAG-mesh/blob/ecfab552979f57e18e15b6499eb10a0c61c16eac/ARD.md) · [C4 model](https://github.com/amazen33/omni-stream-RAG-mesh/blob/ecfab552979f57e18e15b6499eb10a0c61c16eac/docs/c4-model/C4_MODEL.md)

| Capability | Compatibility contract | Reference tests at the pinned commit |
| --- | --- | --- |
| Ingestion and retrieval | `/ingest-sample`, `/ask`, safe validation and errors, ranking/bounds/eviction in the local store, optional model call, compensation when a subsequent audit write fails | `test_api.py`, `test_memory_retrieval.py`, `test_resilience.py`, `test_synthetic_corpus.py`, `chaos/test_retrieval_chaos.py` |
| Privacy, event delivery, and audit | Canonicalized versioned HMAC tokens before downstream effects, server-owned correlation, stable Kafka topics/headers/envelopes, bounded publishing retries, and immutable writes where configured | `test_redaction.py`, `test_privacy_boundary.py`, `test_domain.py`, `test_publisher.py`, `test_audit_backends.py`, `chaos/test_lifecycle_downstream_failure.py` |
| Payments | `/payments/transactions`, tokenized v2 Avro events, deterministic scoring, safe review or dependency failure, and isolation from retrieval | `test_payments.py`, `chaos/test_domain_isolation.py` |
| Service operations and security | Process-only liveness, dependency-aware readiness and startup, finite metrics labels, safe error logs, production key validation, and deployment-managed identity | `test_health.py`, `test_runtime_security.py`, `test_http_metrics.py`, `test_process_metrics.py` |
| Packaging and platforms | Local and main profile boundaries, digest delivery, and six Helm profiles (`lab`, `generic`, `onprem`, `aws`, `azure`, `gcp`) plus the separate Twinfra overlay | `test_chart_profiles.py`, `test_helm_approved_changes.py`, `test_mesh_artifacts.py`, `test_kubernetes_bootstrap_artifacts.py`, `test_image_profiles.py`, `test_publish_contract.py`, `test_supply_chain.py` |

Confirm edge cases in the running reference, including JSON coercion, Unicode normalization, token format compatibility, score ordering and tie-breaking, correlation ID structure, and timeout or partial-write behavior. Record the deployment and integrations actually exercised. EventStoreDB, TimescaleDB, Debezium, Schema Registry, MirrorMaker 2, Spark/Flink, and platform recovery require their own acceptance tests.

Run the reference checkout independently and write synthetic contract fixtures for the port. Establish the source reuse terms before importing implementation, schemas, manifests, or test files. [RAG-Mesh source and third-party register](https://github.com/amazen33/omni-stream-RAG-mesh/blob/ecfab552979f57e18e15b6499eb10a0c61c16eac/THIRD-PARTY.md)

## Proposed architecture

Start with one deployable application. Keep domain values and use cases independent of the HTTP, event, model, and provider SDKs. Use bounded contexts for ingestion, retrieval, payments, and governance, with ports for search and vector retrieval, embeddings and inference, audit writes, and event publishing. Resolve provider selection at startup and surface configured-provider failures in readiness. Define the sanitized data boundary before adapters can act on caller input. Evaluate Tokio/Axum and Serde as first candidates when the dependency checks are in place. Assess each adapter for cancellation, deadlines, credential renewal, TLS, transitives, and native libraries before admitting it.

An incremental contract-first port provides checkpoints against existing consumers and an early path to Linux and Windows tests. A direct file-by-file translation would preserve more implementation detail and tie the port to Python-specific adapters and mocks. A service-per-context design would add network, identity, and rollout work before any boundary needs independent deployment. Split a service only with operational evidence and a migration ADR.

## Work orders and exit criteria

| Phase | Scope | Exit evidence |
| --- | --- | --- |
| 0. Plan and CI | Pin the reference, establish release-input checks, add a dependency-free Rust crate and `top_k` tests, run the original Python test suite | Green Rust checks on both hosted OSes, both reference suites and smoke tests, and passing release checks on the reviewed PR head |
| 1. Offline vertical slice | Implement correlation, health, settings validation, redaction, in-memory ingestion and retrieval, and partial-write compensation. Publish an OpenAPI compatibility contract. | One black-box suite drives both processes with synthetic data and checks statuses, schemas, correlation, ranking, and safe failure. Exact matches for deterministic fields. Test development defaults and production fail-closed startup. |
| 2. Adapters and streams | Implement the existing Kafka and payment contracts, OpenSearch, model and embedding adapters, and immutable audit adapters for S3/MinIO, Azure Blob, and GCS. Exercise Chroma as an optional lab adapter. | Test delivery and replay, event schema and headers, credential failures, deadlines, retries, review outcomes, and isolated dependencies using disposable services. Require provider tests for each claimed capability. |
| 3. Platform and delivery parity | Validate container contracts, Helm profiles, common gateway behavior, workload identity, immutable audit, and operating metrics. Reuse existing deployment assets when the source terms are established. | Render and validate every selected profile, deploy on disposable Kind, and run owner-approved acceptance on qualified target environments. Produce signed, digest-keyed release evidence and an exercised rollback. |
| 4. Extensions | Propose versioned citation/provenance metadata, secure retrieval filters, and durable idempotency with an outbox. Assess additional model gateways and search adapters against the same ports. | ADR and consumer review for each contract change. Test access boundaries, relevance and citation quality, retry and replay after restart, storage cost, and rollback of schema or configuration changes. |

Phase 1 establishes authentication and authorization dependencies with platform owners. RAG-Mesh currently delegates end-user authentication to the edge. Govern tenant identity, policy evaluation, and retrieval authorization explicitly before any shared-tenant or direct-to-service path is accepted. Preserve D-O12-style separation of shipped dependencies and lab tools. Preserve existing timeout, fallback and compensation semantics until a versioned design is accepted. Distinguish recorded compensations from durable undo and delivery guarantees.

## Platform acceptance

| Platform | Common contract | Platform-specific evidence |
| --- | --- | --- |
| Linux and Windows development | Locked Rust build and offline tests with synthetic data | Hosted runner logs. Linux is the OCI target. |
| Local Compose and disposable Kind | Same HTTP endpoints, probes, metrics, and synthetic tests | Local adapter emulation, Helm validation, and controlled failures and restarts |
| On-prem kubeadm and generic Kubernetes | Helm workload contract and non-root read-only runtime | Storage, gateway policies, SPIRE Workload API socket, Istio STRICT mTLS, and isolated restore evidence |
| EKS, AKS, and GKE | Same image digest and Helm contract, using environment values | Workload IAM, network policy, audit retention enforcement, test writes, and gateway routing verified per provider |
| Twinfra | Single ephemeral workload behind APISIX in its initial profile | Owner-approved gateway and identity evidence, approved main image digest, Argo CD sync and smoke receipt |

## Tests and parity decisions

Run the original pinned pytest suite on Python 3.12 and 3.13 from its separate checkout with the hashed dev lock. Keep its results as the baseline and preserve the original dependency mocks. Run Rust unit and integration tests independently on Linux and Windows. The first Rust tests cover every supported `top_k` integer plus omitted and out-of-range inputs. A future HTTP port must additionally check JSON and response behavior against the reference.

At the pinned RAG-Mesh commit, both Python test jobs passed pytest, downstream-failure tests, the HTTP smoke test, and the Helm profile comparison. The same upstream run failed its ADR-0049 image and lock scan. This records application test evidence and an open supply-chain gate for the reference. [RAG-Mesh Actions run](https://github.com/amazen33/omni-stream-RAG-mesh/actions/runs/42609952130)

Require positive, boundary, and failure cases for each row in the contract map before declaring parity. For HMAC, event schemas, and response validation compare against synthetic golden vectors. For UUIDs, timestamps, and traces check format, linkage, uniqueness, and propagation. Use deterministic model doubles for request tests, and evaluate real models separately for retrieval quality, citations, and unsafe outputs. Preserve every source scenario or record its rationale when superseded by an equivalent test. Establish a pre-migration QoS baseline with the reference corpus and compare p95 latency, error rate, resource usage and retrieval quality under matched load and approved thresholds.

Keep evidence traceable to the exact application revision, reference commit, dependency locks, image digest where applicable, and the platform profile. Report local tests, hosted CI, disposable cluster runs, and owner-run acceptance separately. See [development and release governance](../RELEASING.md) for the release gates.
