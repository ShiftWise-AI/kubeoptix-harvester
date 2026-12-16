# Release notes

## Unreleased

### Added

- Added per-namespace capacity inventories for ResourceQuota spec/status usage and limits, LimitRange defaults, and effective container resource values observed in admitted Pods.
- Inventories explicitly report missing quotas and LimitRanges and retain collection timestamps, source resources, resource versions, and creation timestamps.
- Added network isolation inventories preserving NetworkPolicy rules and selectors, Pod and namespace labels, supported administrative and CNI-specific policies, and OpenShift network configuration. Cluster-wide evidence is stored separately.
- Network inventories distinguish empty, unavailable, and uncollected or failed sources; effective network flows are not evaluated.

### Changed

- Collection removes Secret manifests and redacts PEM private keys from retained artifacts, including artifacts left by previous runs.
- TLS probe failures are recorded in the evidence and return a nonzero collection status.
- Incomplete network isolation collection retains partial evidence and returns a nonzero status. The Helm chart grants list access to supported optional network policy APIs.

## v1.0.12 — 2026-12-15

### Changed

- Updated the release workflow to target the shared Operator image update pull request against `develop` rather than `main`.
- Updated release guidance to require promoting the Operator changes from `develop` to `main` in a separate manual pull request.

### Runtime impact

- No application runtime or API changes are included in this release.
