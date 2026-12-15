# Contributing

This repository is one component of the KubeOptix platform.

## Branches

- Keep only `develop` and `main` as long-lived branches.
- Start changes from `develop`; `main` is the production/release branch.
- Local `feature/*`, `fix/*`, and `copilot/*` branches may target `develop`; local `fix/*` and `copilot/*` branches, or `develop`, may target `main`.
- To sync `main` into `develop`, start a `fix/*` branch from `develop`, merge `main` into it, and open a PR to `develop`. Use a merge commit, not squash or rebase, to preserve `main` in the history.
- Describe the change, impact, and validation when proposing a merge from `develop` to `main`.

## Validation and releases

Pull requests run branch governance, Python and shell validation, Semgrep, Trivy, and a non-root container build. `main` and `develop` require `check-flow` and `ci-required`. Merges to `main` skip the redundant validation-image build, but still test and scan the exact release image before publication. Only the current, highest release updates `latest` and contributes its digest pin to the shared Operator PR `feature/components` → `develop`. Concurrent updates retry without force-push and preserve other service pins. After merging into Operator `develop`, promote those changes to `main` with a separate manual PR. The workflow neither approves nor merges PRs, deploys to OpenShift, nor closes existing update PRs.

Merge the Operator shared updater into `develop` **before** enabling these service changes. Release retries must reuse the original full merge commit SHA through `workflow_dispatch`; do not delete or move version tags. The `quay-release` environment is restricted to `main` without additional approval and contains `OPERATOR_TOKEN`. `QUAY_USERNAME` and `QUAY_PASSWORD` must remain available.

`develop` and `main` require a PR with an up-to-date branch and passing checks, with no bypass. GitHub may request review based on [CODEOWNERS](.github/CODEOWNERS), but no separate approval is required. `pedroarraes` reviews and merges PRs manually, including his own. Cluster delivery may follow the Operator's automatic OLM subscription.

## Commands

```bash
git fetch origin
git switch develop
git pull --ff-only origin develop
```