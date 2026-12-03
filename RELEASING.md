# Development and release governance

Follow the [RAG-Mesh release procedure](https://github.com/amazen33/omni-stream-RAG-mesh/blob/ecfab552979f57e18e15b6499eb10a0c61c16eac/RELEASING.md) and [architecture governance](https://github.com/amazen33/omni-stream-RAG-mesh/blob/ecfab552979f57e18e15b6499eb10a0c61c16eac/docs/TOGAF_Architecture_Definition.md).

## Pull requests

- Define the work order, affected contracts, acceptance tests, and evidence required. Record architecture or policy decisions in ADRs. Update the API contract, C4 views, and deployment documentation with the change they describe.
- Land changes through PRs to `main`. Update `CHANGELOG.md` under `[Unreleased]` or record the reason in the PR and use `changelog:skip`. Keep `VERSION`, the Cargo package version, and `Cargo.lock` synchronized.
- Require `release-checks`, `Rust (ubuntu-24.04)`, `Rust (windows-2025)`, `RAG-Mesh reference (Python 3.12)`, and `RAG-Mesh reference (Python 3.13)` on `main` and maintained `release/**` branches once those job names have appeared in Actions. Preserve deletion and force-push protection and the immutable `v*` tag rules. The repository owner controls activation of GitHub rulesets.
- Use full-commit pins for third-party Actions, read-only PR permissions, and no deployment credentials in test jobs. Review CI evidence for the PR head that will land.

## Dependency and artifact admission

Before adding the first crate, enable locked dependency checks for registry and git sources, approved licences and notices, advisories, and the 14-day release cooling window. Retain the effective policy, lockfile, tool versions, and evidence. Extend the dependency register to native libraries, base OS packages, service tiers, and separately governed model artifacts. Require exact owner-approved exceptions with rationale, expiry, and remediation tracking.

Cargo applies the 14-day minimum during registry resolution. The release check verifies each locked crates.io version against its published SHA-256 and UTC publication timestamp and records evidence in the job log. External crate admission also requires licence verification and the advisory gate.

Record owner-reviewed crate licences in `security/cargo-license-approvals.toml`. Replace the empty bootstrap list with `[[approvals]]` entries for reviewed artifacts. Each entry names `name`, `version`, `sha256`, the exact `manifest_license` and `manifest_license_file` values that are present in the archive, an `approved_license` choice, an `owner_decision` reference, and a `notices` table keyed by crate-relative paths with SHA-256 values. The owner reviews the SPDX choice and distribution obligations against the RAG-Mesh licence policy.

CI verifies the archive checksum, the packaged manifest, and each notice digest. The notice inventory includes the manifest's licence file, conventional licence and notice filenames, and files under licence directories. Include other obligation-bearing files identified during review. CI logs the matching evidence for the locked artifact.

Carry forward ADR-0049 when a crate or image is introduced. Block KEV findings regardless of fix status, fixable Criticals, new fixable Highs, and existing fixable Highs aged at least 14 days from first sighting. Retain lower and unfixed findings and evaluate them against the policy. Fail on missing or invalid scanner inputs. Retain the SBOM, scan result, advisory data timestamp, licence inventory, and build provenance for the exact deliverable. RustSec findings feed this evidence alongside OS and native-library coverage.

For Cargo, release CI scans the exact union of candidate and base crate versions in one SHA-256-pinned OSV Scanner 2.6.0 invocation and evaluates the results with the CISA KEV catalogue. The workflow publishes scanner output, catalogue evidence, evaluation, and first-seen history. Only pushes to `main` save history. Identity follows the crate name and advisory aliases across version changes. A base containing external crates requires a valid history snapshot. If cache retention removes it, recover it from trusted post-merge evidence before admitting further dependencies.

Record any owner-approved waiver in `security/cargo-advisory-exceptions.toml` using an `[[exceptions]]` entry with `name`, `version`, `advisory`, `severity`, `owner`, `approved_by`, `reason`, `created_on`, and `expires_on`. Fixable findings require `work_order`. Scope each decision to the exact crate version and advisory.

## Dev → Candidate → Stable

| Stream | Evidence and authority |
| --- | --- |
| Dev | Merges to `main` run CI. Keep development builds out of the image registry. |
| Candidate | Prepare release notes in a PR. An authorized `vX.Y.Z-rc.N` tag on the release commit creates a prerelease for review. Keep the candidate out of public image publishing. |
| Stable | After owner acceptance, `vX.Y.Z` points to the accepted candidate commit. The owner publishes the stable draft. Verify and scan the OCI archive, publish the verified digest, and attach signed provenance. Immutable tags are never moved or deleted. |
| Deployment | Promote the approved image digest through the Helm values consumed by the authorized GitOps controller. For Twinfra use Argo CD. Require explicit owner authorization, environment-specific validation, smoke tests, and a rollback target. |

Phase 0 runs the CI and release-input checks. Tag validation, registry publishing, deployments, and GitHub ruleset activation are later work with separate acceptance evidence.
