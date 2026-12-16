# Release notes

## Unreleased

### Added

- Added per-namespace capacity inventories for ResourceQuota spec/status usage and limits, LimitRange defaults, and effective container resource values observed in admitted Pods.
- Inventories explicitly report missing quotas and LimitRanges and retain collection timestamps, source resources, resource versions, and creation timestamps.

## v1.0.12 — 2026-12-15

### Changed

- Updated the release workflow to target the shared Operator image update pull request against `develop` rather than `main`.
- Updated release guidance to require promoting the Operator changes from `develop` to `main` in a separate manual pull request.

### Runtime impact

- No application runtime or API changes are included in this release.
