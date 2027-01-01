# Release notes

## Unreleased

### Added

- Added provider-key and representative credential fixtures for artifact
  sanitization in ConfigMaps, YAML files and pod logs. The test coverage
  documents regex-based blind spots and keeps collection independent of
  external inference providers.
- Added retention for collection manifests and run-scoped snapshots: the current
  manifest and provenance remain protected, older manifests are removed, and
  snapshots expire after a configurable 24-hour default.
- Added per-namespace capacity inventories for ResourceQuota spec/status usage and limits, LimitRange defaults, and effective container resource values observed in admitted Pods.
- Added per-namespace storage inventories correlating PVC/PV state, access modes, StorageClass, CSI attachments and topology, plus sanitized snapshot and backup/recovery metadata. Runtime usage and performance metrics are explicitly marked unavailable.
- Inventories explicitly report missing quotas and LimitRanges and retain collection timestamps, source resources, resource versions, and creation timestamps.
- Added network isolation inventories preserving NetworkPolicy rules and selectors, Pod and namespace labels, supported administrative and CNI-specific policies, and OpenShift network configuration. Cluster-wide evidence is stored separately.
- Network inventories distinguish empty, unavailable, and uncollected or failed sources; effective network flows are not evaluated.
- Added SCC manifests and RBAC grant evidence, authorized ServiceAccount associations, controller security templates, and per-Pod admission SCCs. Admitted security contexts and runtime UID/GID observations remain separate; no Secrets or private keys are collected by this inventory.
- Added cluster-wide RBAC inventories with all namespace and cluster role bindings, resolved role rules, subject identities, ServiceAccount token automount settings, and explicit partial-collection status. Secret contents and tokens are excluded.
- Added per-container pod log sampling with namespace, pod, container and workload identity, normalized timestamps and levels, startup/shutdown events, and stack traces, summarized in `resources/log-sampling/run-<id>/summary.json`.
- Log sampling reports `collected`, `empty`, `not_enabled`, `failed` and `expired` statuses with reasons, marks truncated samples, and lists failures and expired logs in the summary.
- Refactored sensitive-data redaction with credential and private-key masking, plus validated PII detection for `pt-BR`, `en-US`, `es-ES` and `it-IT`. Locale selection is configurable with `LOG_ANONYMIZATION_LOCALES` (default `auto`).
- Added authoritative `anonymizeApplicationLogs` lookup from the Configurations
  service before every collection. Log anonymization is limited to
  `apps/*/pod-logs`, failures permanently guard artifact exposure until cleanup
  or a successful retry, and Helm/local URL configuration is documented.
- Added `/collect/status/details` to report collection state, progress, errors, and incremental per-namespace status for the current run.

### Changed

- Added a deterministic collection-reduction fixture that compares file counts,
  byte totals and category totals before and after scope, deduplication and
  retention changes, while failing on lost required artifacts.
- PackageManifest collection is restricted to manifests for operator packages
  installed in each namespace, derived from CSV and Subscription evidence.
- Deduplicated identical `apps/` and `resources/` manifests in the producer,
  removed the legacy `events.events.k8s.io` representation, and retained
  distinct same-name objects as conflicts in collection metadata.
- Reduced namespace collection scope by excluding unconfirmed or redundant resource kinds, including BuildConfigs, Builds, ImageStreams, ImageStreamTags, ImageTags, OpenShift authorization roles and bindings, ControllerRevisions, Ingresses and the duplicate events API.
- Documented the assessment artifact scope and the retained YAML, logs, certificates, quantum evidence, collection manifest and source-status data.
- Collection removes Secret manifests and redacts PEM private keys from retained artifacts, including artifacts left by previous runs.
- Quantum metadata now uses schema v4 and reports separate `verified`,
  `unverified` and `failed` TLS probe counts. When unverified probing is
  enabled, successful fallback handshakes retain negotiated parameters and
  certificate verification findings, including self-signed chains and weak
  keys, without failing collection. Handshakes that cannot complete remain
  incomplete and return a nonzero collection status.
- Incomplete network isolation collection retains partial evidence and returns a nonzero status. The Helm chart grants list access to supported optional network policy APIs.
- Incomplete SCC/security context collection retains partial evidence and returns status 2. Helm adds read-only SCC and RBAC list permissions, without granting SCC use or impersonation.

- Pod logs are now stored per container as `apps/<app>/pod-logs/<pod>/<container>.log` (previously `<pod>.log`), with previous-container logs saved as `.previous.log`. Failed or partial log sampling retains evidence and returns status 2.

### Fixed

- Cluster-wide RBAC evidence is collected once for aggregated namespace runs,
  while isolated namespace collection still collects it normally.
- Collection manifests now derive the top-level collection status from the execution exit code, the journal for that run and the expected collection scope. They include sanitized status reasons, preventing unexplained `incomplete` states and stale journal data reuse.
- SCC collection now accepts Roles and ClusterRoles with null rules as empty rule lists, preserving other grants instead of aborting collection.
- RBAC collection reports bindings to missing roles as warnings instead of failing when all sources were read successfully; failed reads remain errors.

## v1.0.12 — 2026-12-15

### Changed

- Updated the release workflow to target the shared Operator image update pull request against `develop` rather than `main`.
- Updated release guidance to require promoting the Operator changes from `develop` to `main` in a separate manual pull request.

### Runtime impact

- No application runtime or API changes are included in this release.
