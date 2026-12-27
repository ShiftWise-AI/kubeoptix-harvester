# KubeOptix Harvester

> **One-line elevator pitch:** Collect Kubernetes/OpenShift workload artifacts, logs, certificate metadata, and TLS evidence for downstream KubeOptix assessment.

[![CI](https://img.shields.io/github/actions/workflow/status/ShiftWise-AI/kubeoptix-harvester/ci-release.yml?branch=main&style=flat-square)](https://github.com/ShiftWise-AI/kubeoptix-harvester/actions)
[![Release](https://img.shields.io/github/v/release/ShiftWise-AI/kubeoptix-harvester?style=flat-square)](https://github.com/ShiftWise-AI/kubeoptix-harvester/releases)
[![License](https://img.shields.io/github/license/ShiftWise-AI/kubeoptix-harvester?style=flat-square)](LICENSE)
![Python 3.12 CI](https://img.shields.io/badge/Python-CI%203.12-3776AB?style=flat-square&logo=python&logoColor=white)

**Project status:** Active development.

---

## Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Architecture & Ecosystem Role](#architecture--ecosystem-role)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [Usage & Examples](#usage--examples)
- [Development & Testing](#development--testing)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## Overview

KubeOptix Harvester is a small OpenShift collection and sanitization toolkit. It connects to a live cluster, inventories namespaces and workloads, exports manifests and pod logs, and writes the results under `/app/data/assessment` for downstream analysis. The project also scans collected files for common secret patterns so sensitive values can be removed before the data is shared or stored outside the cluster.

The main runtime is a FastAPI service that exposes endpoints to trigger a collection job, check progress, list namespaces, and inspect the generated artifacts. The Helm chart packages the application for deployment on OpenShift and wires it to a StatefulSet, Service, PVC, and build pipeline.

## Key Features

- Collects worker node manifests from the cluster.
- Enumerates namespaces and lists cluster resources.
- Collects namespace-level resources and pod logs.
- Records namespace ResourceQuota usage and limits, LimitRange defaults, and effective pod resource values.
- Correlates PVCs with PV, StorageClass, CSI, attachment, topology, snapshot, and backup/recovery metadata without exporting sensitive volume handles or parameters.
- Extracts certificate metadata from namespace Secrets, ConfigMaps, and Routes.
- Collects TLS migration evidence and automatically probes Route TLS endpoints.
- Removes common secret and sensitive data patterns from collected files.
- Exposes a REST API for starting and monitoring collection runs.
- Deploys on OpenShift through the included Helm chart.

## Architecture & Ecosystem Role

Harvester is the collection layer in the ShiftWise AI assessment workflow. It gathers cluster artifacts and writes them to shared storage for Analyzer and Core AI; it does not itself assess workloads or render reports.

```mermaid
flowchart LR
    Cluster[OpenShift / Kubernetes cluster] --> Harvester[KubeOptix Harvester]
    API[Harvester REST API] --> Harvester
    Harvester --> Artifacts[Manifests, logs, and metadata]
    Artifacts --> Analyzer[KubeOptix Analyzer]
    Artifacts --> CoreAI[KubeOptix Core AI]
    Harvester --> Storage[Shared assessment storage]
```

### Technology Stack

- Bash for cluster collection scripts.
- Python 3 for sanitization and the FastAPI API.
- FastAPI and Uvicorn for the HTTP service.
- OpenShift CLI (`oc`) and Kubernetes resource APIs.
- Helm for installation and deployment.
- OpenShift `BuildConfig`, `ImageStream`, and `StatefulSet` resources.

### Project Structure

```text
kubeoptix-harvester/
├── Containerfile                   # Runtime image definition
├── install.sh                      # OpenShift/Helm installation helper
├── run.sh                          # Local collection wrapper
├── run-ocp.sh                      # Primary cluster collection entry point
├── requirements.txt                # Python runtime dependencies
├── src/
│   ├── anonymization.py            # Sensitive data masking utility
│   └── api.py                     # FastAPI service and collection endpoints
├── collectors/
│   ├── oc_collect_all_namespaces.sh
│   ├── oc_collect_certificates.sh
│   ├── oc_collect_namespace.sh
│   ├── oc_collect_namespaces.sh
│   ├── oc_collect_worknodes.sh
│   └── oc_remove_secret_manifests.sh
├── helm/
│   └── kubeoptix-harvester/
│       ├── Chart.yaml
│       ├── values.example.yaml
│       └── templates/
├── .containerignore
├── .copilotignore
├── .helmignore
├── README.md
└── .gitignore
```

## Prerequisites

- `oc` authenticated to the target OpenShift/Kubernetes cluster.
- Python 3 and Bash with standard shell utilities.
- `jq`, `openssl` (1.1.1 or later), and `base64` for certificate metadata collection.
- Read permissions for the selected namespaces, including ResourceQuotas, LimitRanges, PVCs, Pods, Secrets, ConfigMaps, Routes, and logs; storage inventory also requires read access to PVs, StorageClasses, VolumeAttachments, CSI drivers, and optional snapshot/Velero APIs. Worker-node collection also requires node read access.
- Helm 3 for chart installation; Podman or Docker is optional for building the container image.

## Quick Start

Authenticate to the intended cluster and verify the active identity:

```bash
oc login https://api.example.com:6443
oc whoami
```

Collect the requested namespaces and pod logs:

```bash
./run-ocp.sh --namespaces "app-a app-b" --tail-lines 300
```

The collection output root is `/app/data/assessment`. For local checkouts, collection through the API requires the container filesystem layout; run `run-ocp.sh` directly or use the provided container image.

## Configuration

The main configurable values are exposed through Helm values and command options:

| Setting | Default | Description |
| :--- | :--- | :--- |
| `namespace.name` | `shiftwise-ai` | Target OpenShift project |
| `service.api.port` | `8000` | API service port |
| `persistence.size` | `10Gi` | PVC capacity |
| `persistence.accessModes` | `ReadWriteMany` | Requires a compatible storage backend |
| `persistence.mountPath` | `/app/data` | Application data mount |
| `scalePolicy.maxReplicas` | `1` | Maximum replicas |
| `podEnv.HOME` | `/tmp` | Writable home directory |
| `podEnv.KUBECONFIG` | `/tmp/.kube/config` | Kubeconfig path for CLI tooling |
| `podEnv.configurationsServiceUrl` | `http://kubeoptix-configurations:8080` | Base URL of the Configurations service |
| `podEnv.configurationsSettingsTimeoutSeconds` | `5` | Timeout for `GET /system-settings` |
| `LOG_LEVEL` | `INFO` | Python logging level |
| `--tail-lines` | `300` | Maximum log lines collected per pod |
| `routeTLS.trustedCA.configMapName` | empty | Existing ConfigMap containing a trusted Route CA bundle |
| `routeTLS.trustedCA.key` | `ca-bundle.crt` | ConfigMap key containing the PEM CA bundle |
| `routeTLS.allowUnverifiedProbe` | `true` in example values | Allow an additional unverified handshake after certificate verification fails |

Review the chart's [`values.example.yaml`](helm/kubeoptix-harvester/values.example.yaml) and the detailed [configuration reference](#configuration-reference) before deployment. The in-cluster service account uses a token to access the Kubernetes API; review RBAC permissions and grant only the access collection requires.

## Usage & Examples

### Collection Flow

`run-ocp.sh` performs three steps:

1. Reads `GET /system-settings` once and captures the required boolean
   `anonymizeApplicationLogs`. A failed or invalid request prevents collection.
2. Collects YAML manifests for nodes labeled `node-role.kubernetes.io/worker`.
3. Collects the selected namespaces, capacity and storage inventories, autoscaling, network isolation,
   security context and cluster-wide RBAC evidence, certificate metadata, and TLS migration evidence with
   `oc_collect_all_namespaces.sh`, including active Route probes.
4. Removes YAML manifests with `kind: Secret`, redacts PEM private keys, and, only
   when configured with `true`, anonymizes application `.log` files beneath
   `apps/*/pod-logs` before releasing the artifacts.

Cleanup runs before collection to remove sensitive artifacts left by earlier runs, and again before completion. If autoscaling, network, security context or RBAC evidence is incomplete, evidence is retained but the collection command returns a nonzero status. Failed TLS probes are retained as incomplete evidence and reported as warnings without failing the collection.

The configuration is read again for the next collection. For direct local
execution, set `CONFIGURATIONS_SERVICE_URL` to the service base URL, for example
`http://localhost:8080`. Helm sets the in-cluster base URL with
`podEnv.configurationsServiceUrl`. URLs must not contain credentials.

When `--namespaces` is omitted, the collector uses the `default` namespace. Namespace arguments are passed as a space-separated string, for example `"app-a app-b"`.

### Artifact scope policy

The assessment input keeps the YAML manifests and pod logs consumed by the
scanner, worker-node YAML, certificate evidence, quantum evidence, the current
collection manifest, and explicit source statuses.

The following namespace resource kinds are not collected because no current
consumer or declared requirement has been confirmed:

- `controllerrevisions.apps`
- `ingresses.networking.k8s.io`
- `buildconfigs.build.openshift.io`
- `builds.build.openshift.io`
- `imagestreams.image.openshift.io`
- `imagestreamtags.image.openshift.io`
- `imagetags.image.openshift.io`
- `roles.authorization.openshift.io`
- `rolebindings.authorization.openshift.io`

`events.events.k8s.io` is excluded as a duplicate representation because
`resources/events/` remains the canonical event source. Cluster and namespace
specialized inventory files, package manifests, duplicate apps/resources
representations, and old collection manifests are tracked by separate
retention/deduplication work items before removal.

### Collection metadata

`run-ocp.sh` writes `_collection-metadata/run-<id>/manifest.json` after
sanitization, including for unsuccessful runs. It indexes files created or
changed by that run without modifying their formats. Each entry includes a
SHA-256 checksum, namespace, cluster identifier, collection window, UTC
timestamps, client version, freshness deadline and collection status. The
cluster identifier is the UID of `kube-system`; if it cannot be read, it is
null and its status explains why. Freshness expires 24 hours after the
artifact's recorded collection ends; consumers must compare `expires_at` with
the current time.
The window describes the collection process, not the time range covered by
tail-limited pod logs.

The manifest records sanitized `oc get`, `oc logs` and API discovery outcomes.
The collectors explicitly associate each manifest, node YAML and pod log with
the command that wrote it, without inferring resource names from filenames.
Its `source_event` is an index into `sources`; where the individual command
cannot be established, the reference is null and its collection status is
`unknown`, independently of the overall run status. Empty results,
absent named objects, unavailable APIs, authorization failures and other
failures have distinct statuses. Empty quota and limit-range lists additionally
have `configuration_status: not_configured`. The scope records unselected
namespace workloads as `out_of_scope`, missing expected inventories as
`not_collected`, and whether operator evidence was configured. Authorization
errors contain no server error details. Run status may be `incomplete` even
when the legacy collection command exits successfully. An `oc` client version
reported as `unknown` is recorded as null with
`client_version_status: not_available`.
The top-level `collection_status_reasons` field lists sanitized reasons for
`incomplete` or `failed` runs, derived from the same execution's exit code,
source journal and scope.
Unavailable previous-container logs are recorded as `not_available` and make
the run incomplete; existing current-container logs remain available.

When a resource appears under both `apps/` and `resources/`, byte-identical
copies are deduplicated in the producer and the `resources/` copy is removed;
the manifest records the selected `apps/` path. Objects with the same nominal
identity but different contents remain at both paths and are reported as
conflicts instead of being deduplicated. Legacy
`resources/events.events.k8s.io/` data is removed; `resources/events/` remains
the canonical event source. Only artifacts changed in the current run
participate. Standalone artifact collectors also create a manifest in their
output directory. Concurrent collection against the same output directory is
not supported.

### Collection input retention

The assessment input PVC retains the current collection manifest and the
run-scoped artifacts referenced by that manifest. A collection completion
removes prior `_collection-metadata/run-*` manifests; it does not rewrite or
remove the current manifest, source journal entries, source states or artifact
provenance.

Expired run snapshots under `run-*` directories are removed after
`HARVESTER_RETENTION_HOURS`, defaulting to 24 hours. The current manifest and
every current run directory referenced by it are protected. Cleanup is applied
only after the collection subprocess finishes; it runs before the success
result is reported and fails the collection if persisted artifacts cannot be
cleaned safely.

The reduction validation uses a fixed before/after fixture and the same
producer deduplication and retention functions used by collection. It compares
file counts, bytes and totals by category, identifies removed and preserved
paths, and fails if any required artifact is lost or the fixture does not
actually shrink.

No separate audit-history destination is configured. Historical manifests and
snapshots are therefore retained only in the input PVC according to this
policy, not copied elsewhere. Audit requirements should be handled by an
external archive outside `/app/data/assessment`.

### Direct Collection

Authenticate first and check the active identity:

```bash
oc login https://api.example.com:6443
oc whoami
```

Run a collection from the repository checkout:

```bash
./run-ocp.sh --namespaces "app-a app-b" --tail-lines 300
```

The output root is always `/app/data/assessment`. The `-o`/`--output-dir` option is accepted by the lower-level collectors for composition, but `run-ocp.sh` normalizes the final output path to `/app/data/assessment`.

Individual collectors can be used when needed:

```bash
./collectors/oc_collect_worknodes.sh -o ./output
./collectors/oc_collect_namespace.sh -n app-a -o ./output --tail-lines 100
./collectors/oc_collect_namespaces.sh
./collectors/oc_remove_secret_manifests.sh -d ./output --dry-run
```

### Namespace capacity inventory

Each namespace collection writes
`<output_dir>/<namespace>/resources/capacity/run-<unique-id>/inventory.json`.
The inventory preserves each ResourceQuota's `spec` and `status` separately,
including resource-specific `hard` and `used` values for CPU, memory, storage,
and object counts. It records LimitRange specifications, including configured
`default` and `defaultRequest` values, plus container requests and limits read
from persisted Pod specs after admission. The report identifies namespaces
without a ResourceQuota or LimitRange and records collection timestamps,
resource versions, creation timestamps, and source resource kinds. A failed
read is reported as an error rather than as an absent quota.

### Namespace storage inventory

Each namespace collection writes
`<output_dir>/<namespace>/resources/storage/run-<unique-id>/inventory.json`.
PVCs are correlated with PV claim references and report pending, bound, or
mismatch states while preserving Kubernetes access modes. The inventory includes
PV phase and capacity, related StorageClass and CSI driver metadata, attachment
state, zone topology, pod-to-node observations, and available snapshot and
Velero backup/restore metadata. Volume handles, CSI volume attributes, attachment
details, snapshot handles, and StorageClass parameters are not exported.
Usage, IOPS, latency, and throughput are marked unavailable because runtime
storage metrics are not collected.

### Autoscaling and disruption inventory

Each namespace collection writes
`<output_dir>/<namespace>/resources/autoscaling/run-<id>/snapshot.json` and
`history.json`. The snapshot retains HPA autoscaling/v2 specs and statuses,
including all metric types, behavior, conditions and last scale time; PDB specs
and statuses; and VPA targets, update policies and recommendations. Workload
replica counts and selectors, Pod labels and owner references provide evidence
for correlating HPA/VPA targets and PDB selectors with workloads and Pods.
Only replica-related workload spec fields are included. Custom scale targets
outside the listed workload kinds must be resolved separately.

The history file contains one HPA status observation per object in that run,
not a controller event log or a reconstructed scaling timeline. Earlier runs
remain separate; consumers combine their history files when needed, using
namespace and UID to distinguish recreated objects. Deleting assessment data
also deletes this history. Collection is not atomic across resources and cannot
observe changes between runs.

Every object has a UTC observation time and a freshness deadline 24 hours later.
Consumers compare the deadline with their current time. Resource-level statuses
distinguish empty lists, unavailable optional APIs, authorization errors and
failed reads. A missing VPA API is not an error; authorization or read failures
produce partial evidence and exit status 2. VPA collection requires `get` and
`list` access to `verticalpodautoscalers.autoscaling.k8s.io`.

### SCC and Pod security inventory

Each selected namespace writes
`<output_dir>/<namespace>/resources/security-context/run-<id>/inventory.json`,
referencing `_cluster/security-context/run-<id>/inventory.json` through
`cluster_inventory`. Both share a run ID. Cluster evidence contains SCC policy
fields (including users/groups), ClusterRoles restricted to SCC `use` rules,
and ClusterRoleBindings. Namespace evidence contains the corresponding Roles,
RoleBindings, and ServiceAccount identities, never ServiceAccount tokens.
Authorization associations preserve direct SCC and RBAC grant sources, including
ServiceAccount groups and wildcard roles. They are observed grants, not access
reviews: missing grants never mean denied, and failed reads mark authorization
incomplete. No impersonation or SCC `use` permission is granted to the collector.

Controller `declared_template` fields are read from persisted Deployments,
DeploymentConfigs (when available), StatefulSets, DaemonSets, ReplicaSets,
ReplicationControllers, Jobs, and CronJobs, not original submitted manifests.
Pod `admitted_spec` records securityContext at Pod and container level, including
init/ephemeral containers, UID/GID settings, capabilities, privileged,
allowPrivilegeEscalation, SELinux, hostNetwork/hostPID/hostIPC, read-only root
filesystems, and mount readOnly flags. Volume names and types are retained, but
not Secret projections, inline volume data, environment variables, or arbitrary
annotations. Mount flags describe configuration, not verified filesystem access.

The effective SCC comes only from each persisted Pod's `openshift.io/scc`
annotation. Owner UIDs associate Pods through ReplicaSets/Jobs to parent
workloads, preserving different SCCs across replicas. No SCC is inferred from
templates or grants when Pods or annotations are unavailable. Admission evidence
describes persisted Pods, not admission audit logs, rejected requests, or the
identity of every mutating admission plugin.

Runtime UID, GID, and supplemental groups are preserved only when exposed by
`status.*ContainerStatuses[].user.linux`; unavailable runtime identity is not
replaced with configured runAsUser/runAsGroup or image defaults. Runtime
capability sets and actual filesystem writability are not observed. SCC
manifests, admitted configuration, and runtime observations remain distinct.
SCC API absence is `not_available`; denied/failed reads are `error` with null
items, not empty policies. Partial evidence persists and returns status 2 while
collection continues for other namespaces. This inventory does not fetch Secrets
or private keys. SCC rules and findings remain the responsibility of Core-AI.

### Cluster-wide RBAC inventory

Each selected namespace collection also writes a separate full-cluster snapshot
at `_cluster/rbac/run-<id>/inventory.json`. It lists namespaces, ServiceAccounts,
Roles and RoleBindings across **all** namespaces, including system namespaces,
plus ClusterRoles and ClusterRoleBindings. The service account needs cluster-wide
`list` permission for these resources. Each source records its status and
observation time; a denied list or invalid role reference makes the collection
incomplete (exit status 2), while retaining the available evidence. Bindings
whose referenced role is absent from a successful list are recorded as
`resolution.status: not_found` and reported as a warning, not a collection
failure. The lists are separate snapshots and may reflect concurrent changes;
other bindings may still grant the subjects access.

Bindings preserve User, Group and ServiceAccount subjects, roleRef, namespace
or cluster scope, and the resolved role with all its rules, including wildcards,
Secret resource names and non-resource URLs. Namespaced roles resolve only in
the binding's namespace; a RoleBinding to a ClusterRole remains namespace-scoped.
ServiceAccount references include their resolved namespace and observation status;
the account inventory records `automountServiceAccountToken` as true, false or
null (unspecified), not the effective Pod setting, which can override it.
Group membership beyond the recorded subjects is not enumerated; the evidence
is not an access review and does not model other authorizers. The RBAC
inventory retains no Secret contents, credentials, token references, labels or
annotations.

### Network isolation inventory

Each selected namespace writes
`<output_dir>/<namespace>/resources/network-isolation/run-<id>/inventory.json`.
Its `cluster_inventory` is a path relative to the output root, pointing to
`_cluster/network-isolation/run-<id>/inventory.json`. Both files share the
same run ID. A separate cluster snapshot is taken for each namespace, so
snapshots can reflect changes between collections.

The namespaced inventory preserves complete Kubernetes NetworkPolicy objects,
including default-deny policies, selectors, every ingress and egress rule,
ipBlocks, ports and protocols. It also collects installed OpenShift
EgressFirewall and EgressNetworkPolicy, Calico NetworkPolicy, and Cilium
NetworkPolicy APIs. Pod labels, IPs, host-network status and identity are
recorded for the selected namespace. The separate cluster inventory includes
namespace identities and labels, OpenShift Network configuration (`spec` and
`status`, including the network type), and installed AdminNetworkPolicy,
BaselineAdminNetworkPolicy, Calico GlobalNetworkPolicy and Cilium
ClusterwideNetworkPolicy resources. Selectors remain in the original policy
objects; namespace labels cover all namespaces, but pod labels cover only
namespaces selected for collection. Collection is not an atomic cluster snapshot.

Each source reports `collected` with its items, `not_configured` with an empty
array after a successful list, `not_available` when discovery confirms the API
is absent, or `error`/`not_collected` with null items on read/discovery failure.
Network, SCC and RBAC list sources also include `collection_status`:
`collected`, `empty`, `not_available`, `not_collected`, `not_authorized`, or
`failed`. A successful empty list does not prove that a particular object was
absent. Their API command errors omit the raw server response.
An inaccessible source or failed API discovery returns status 2 while retaining
partial evidence and continuing with other namespaces. This inventory does not
calculate effective connectivity or account for all possible vendor-specific
policies; `effective_flow` is explicitly `not_collected`. API availability
does not establish which CNI is enforcing traffic.

The service account needs list access to Pods and NetworkPolicies in selected
namespaces, Namespaces cluster-wide, the OpenShift Network configuration, and
the installed optional policy resources. The chart adds a narrowly scoped
cluster role for the optional policy APIs and Network configuration when
`rbac.createClusterRoleBinding` is enabled; the configured cluster-reader role
must provide the core resource permissions.

### Certificate metadata

The namespace collector runs the certificate collector automatically. It can
also be invoked independently:

```bash
bash collectors/oc_collect_certificates.sh -n app-a -o ./output
```

Read access to all three resource kinds is required. Ensure the configured
service account has permission to list Secrets in the selected namespaces;
do not grant wider access than needed. The Helm chart grants this permission
cluster-wide when `rbac.createClusterRoleBinding` is enabled. Listing Secrets
exposes their complete contents, including private keys, not just certificate
metadata. An inaccessible resource or malformed certificate makes the namespace
collection fail and leaves partial results.

It scans PEM certificate blocks in Secret `data`, ConfigMap `data` and
`binaryData`, and Route `certificate`, `caCertificate`, and
`destinationCACertificate` fields, including every certificate in a chain.
Only metadata is written: subject, issuer, serial number, validity dates,
SHA-256 fingerprint, public-key and signature algorithms, key details and curve
when available, and certificate extensions (SAN, constraints, key usage and key
identifiers when present), with the source namespace, resource, and key.

The TLS migration report includes versioned validity, legacy-cryptography and
quantum-resistance assessments. Classifications distinguish certificate-level
PQC from TLS protocol-level key exchange. Unsupported algorithms and incomplete
issuer/chain metadata remain `QUANTUM_UNKNOWN`; ML-KEM values are not treated
as certificate signature algorithms. Duplicate certificates retain all source
references and are available in `unique_certificates`.
Source objects are read into memory;
no certificate PEM, private key, or source manifest is saved or logged.
Certificates in pod files, remote endpoints, DER, or PKCS#12 are not scanned.
This guarantee applies to the certificate collector only: the existing
namespace collector separately exports ConfigMap and Route manifests, which
can contain certificate or key data.

Each invocation creates a separate
`<output_dir>/<namespace>/resources/certificates/run-<unique-id>/` directory, organized
as `<kind>/<resource-name>/<data-key>-<certificate-index>.txt`. The default
output root is `/app/data/assessment`; `-o` overrides it for this standalone
collector. Output is created with owner-only permissions. Collection errors
are reported on stderr and produce a nonzero exit status; already extracted
metadata remains available for analysis.

### TLS migration evidence

The namespace collector writes evidence to
`<output_dir>/<namespace>/resources/quantum-metadata/run-<unique-id>/evidence.json`.
It inventories Route hosts and TLS termination, and pod container image
references and image IDs. It includes structured certificate metadata from the
same collection run. Image names do not prove application or TLS library
versions. It does not execute commands in containers, inspect traffic,
discover external clients, or validate PKI workflows.

**Active probes run by default**, including when the namespace collector is
invoked through the API. Run collection only for namespaces whose TLS Route
hosts are authorized targets. The standalone collector can disable probes:

```bash
python3 src/quantum_metadata.py -n app-a -o ./output --no-probe-routes
```

When active, the collector connects from the
collector's network to each TLS Route's configured host on port 443, with SNI,
using the local OpenSSL client and trust store. It first performs one handshake per Route
with a 10-second timeout, validates the server hostname and certificate chain,
and records the negotiated protocol, cipher and key exchange when available.
The client version and failure status are recorded. Failed probes produce a
warning and an `incomplete` probe summary but do not make the collection return
a nonzero exit status. Failures to collect or write the evidence still fail the
command. A successful handshake is
evidence only for that client and connection; an absent hybrid/PQC negotiation
does not establish lack of support. It does not test all clients, algorithms,
TLS versions, PKI operations, or application compatibility.

For Routes signed by a trusted private CA, create a ConfigMap in the Harvester
namespace containing the PEM trust bundle, then set
`routeTLS.trustedCA.configMapName` and, if necessary, `routeTLS.trustedCA.key`
in the Helm values. The configured bundle is combined with the system CA file
and directory for Route probes only;
standalone collectors can set `HARVESTER_TLS_CA_FILE` to the bundle path.
An absent configured file fails collection rather than disabling verification.
Only trust independently verified CAs. Hostname checks and OpenSSL's security
level remain enabled for verified probes; an insecure certificate key must be
replaced at its source.

The example Helm values enable `routeTLS.allowUnverifiedProbe=true` for test
environments, adding a second
handshake after certificate verification fails. Standalone collectors can set
`HARVESTER_TLS_ALLOW_UNVERIFIED=true`. The certificate verification error is
preserved. If the fallback handshake succeeds, its negotiated protocol, cipher,
and key exchange are recorded on `tls_observation` with status `unverified`;
detailed fallback output remains under
`tls_observation.unverified_observation`. This is a collected observation, not
an authenticated endpoint; it may reach a different backend. Verification
errors such as a weak certificate key remain visible and are counted separately
from failed probes in `tls_probe_summary`.
Collected certificate metadata also reports public-key size and legacy findings
when available; private keys are not retained. This mode does not lower
OpenSSL's security level, so some weak configurations may still prevent a
handshake. Set `routeTLS.allowUnverifiedProbe=false` outside authorized test
environments.

Certificate metadata and weak-key assessments remain in `certificate_evidence`
even when a TLS handshake fails, so downstream consumers can assess the
available certificates independently of the Route observation. A connection
failure alone does not establish that a certificate is weak, and certificates
cannot be attributed to a Route without supporting association evidence.

The versioned JSON (`schema_version: 4`) includes `namespace`, `collected_at`,
`routes`, `pods`, `certificate_evidence`, `tls_client`, `tls_probe_summary`,
`declared_evidence`, and `declared_evidence_coverage`. A summary status of
`completed` means each attempted handshake completed, either with certificate
verification (`verified`) or via the explicitly enabled unverified fallback
(`unverified`); it does not mean quantum readiness. `failed` counts handshakes
that could not be collected, while `unverified` keeps certificate validation
findings visible without treating a successful handshake as a collection failure.
`no_tls_routes` and `disabled` are distinct from completed probes. The main
namespace collector populates certificate evidence from its own run; standalone
collection reports it as `not_collected` unless given
`--certificates-run <run-directory>`.

The `readiness_summary` reports coverage for four required validation
categories: `clients`, `servers`, `tls_libraries`, and `pki`. Its percentage
counts only categories with operator evidence marked `passed`; missing,
documented, failed, and other statuses do not count as passed validation. A
value of `0.0` means none of those categories has a reported pass. Even `100.0`
is only complete operator-reported evidence coverage: it is not independently
verified and does not mean readiness was assessed. The summary separately marks
HNDL data as `operator_evidence_provided` or `not_assessed`; certificate
metadata is never used to infer HNDL sensitivity.

#### Operator evidence

Evidence that cannot be observed automatically can be supplied as a JSON file
for each namespace. For the main command, put files named `<namespace>.json`
in a directory and run:

```bash
./run-ocp.sh --namespaces "app-a app-b" --evidence-dir ./evidence
```

Every selected namespace must have a file; each file's `namespace` must match.
The single-namespace collector accepts `--evidence-file <file>`; the standalone
`src/quantum_metadata.py` accepts the same option. The API does not accept
operator evidence files.

Example `app-a.json`:

```json
{
  "namespace": "app-a",
  "evidence": [
    {
      "category": "tls_interoperability",
      "subject": "client-a to web",
      "status": "passed",
      "source": "integration test report",
      "observed_at": "2026-01-15T12:00:00Z",
      "details": {
        "client_version": "1.0",
        "server_version": "2.0",
        "tls_library": "example 3.0",
        "protocol": "TLSv1.3",
        "key_exchange": "example hybrid group"
      },
      "references": ["internal-test-report-123"]
    }
  ]
}
```

Each record requires exactly `category`, `subject`, `status`, `source`,
`observed_at`, `details`, and `references`. `observed_at` is an ISO 8601
timestamp with timezone; `details` is a nonempty object and `references` is an
array of nonempty strings (which may be empty). Valid statuses are `documented`,
`passed`, `failed`, `not_tested`, `not_applicable`, and `unknown`.
Categories are `clients`, `servers`, `tls_libraries`, `integrations`,
`tls_interoperability`, `pki`, `cryptographic_policy`, `key_protection`,
`performance`, `monitoring`, `recovery`, and `hndl`.

Use `details` to supply the relevant versions and configurations, tested
algorithms and parameters, PKI operations and outcomes, confidentiality and
exposure requirements, performance measurements, or monitoring and recovery
results. The collector does not validate these category-specific contents.
Entries and their statuses are **operator assertions**, not independently
verified observations. Coverage says only whether at least one entry was
provided for a category; it does not establish completeness. Do not include
secrets or private keys in evidence files.

The separate optional HNDL JSON file applies to one namespace and contains
resource-specific declarations. Pass it to the standalone command with
`--hndl-file <file>`:

```json
{
  "resources": [
    {"kind": "route", "name": "web", "data_classification": "confidential",
     "confidentiality_years": 10},
    {"kind": "pod", "name": "web-pod", "confidentiality_years": 20}
  ]
}
```

The same fields can be declared on Routes or pods using annotations
`harvester.kubeoptix.io/data-classification` and
`harvester.kubeoptix.io/confidentiality-years` (a nonnegative integer). File
and annotation values are retained separately, including conflicts; missing
values are null. Unknown resource names, duplicate declarations, and malformed
values fail the collection. Declarations are not automatically propagated
between pods and Routes or converted into HNDL risk. The report is created with
owner-only permissions and can contain sensitive infrastructure identifiers
and classification labels; handle it accordingly.

Neither these observations nor certificate metadata alone establish quantum
readiness or HNDL sensitivity. Validate actual clients, servers, libraries,
PKI workflows, data sensitivity, and confidentiality requirements separately.

### Output Structure

The resulting directory has this general shape:

```text
/app/data/assessment/
├── worknodes/
│   ├── worker-node-01.yaml
│   └── worker-node-02.yaml
└── <namespace>/
    ├── apps/
    │   ├── <app-label>/
    │   │   ├── deployments/
    │   │   ├── deploymentconfigs/
    │   │   ├── statefulsets/
    │   │   ├── configmaps/
    │   │   ├── routes/
    │   │   ├── services/
    │   │   ├── jobs/
    │   │   ├── replicasets/
    │   │   └── pod-logs/
    │   └── __no_app__/
    └── resources/
        ├── certificates/
        │   └── run-<unique-id>/<kind>/<resource>/<key>-<index>.txt
        └── <resource-kind>/<resource-name>.yaml
```

Application resources are grouped using the `app` label. Objects without that label are stored under `apps/__no_app__`. Pod logs contain up to `--tail-lines` lines per pod, with a default of `300`.

### REST API

The service listens on `0.0.0.0:8000` by default. The current implementation reads `LOG_LEVEL` and does not define separate `API_HOST` or `API_PORT` settings.

### Health

```bash
curl http://localhost:8000/health
```

Response: `{"status":"ok"}`

### List namespaces

```bash
curl http://localhost:8000/namespaces
```

The response contains `status`, `count`, and a string array named `namespaces`.
Both this endpoint and `oc_collect_namespaces.sh` exclude `default`,
`openshift`, `hostpath-provisioner`, and names starting with `openshift-` or
`kube-`. The count reflects the filtered list.
This name-based filter also hides applications using those prefixes, including
`openshift-gitops`. It applies only to listing: explicitly requested namespaces
can still be collected, and the CLI default remains unchanged.

### Start a collection

```bash
curl -X POST http://localhost:8000/collect \
  -H 'Content-Type: application/json' \
  -d '{"namespaces":"app-a app-b"}'
```

The job runs in the background and returns:

```json
{
  "status": "accepted",
  "message": "Collection started in the background"
}
```

An empty namespace string returns `400`. Only one collection can run at a time; a second request returns `409`.
Configurations service unavailability, timeout, HTTP `404`, or another request
failure returns `503` with `detail.code` `SETTINGS_UNAVAILABLE`; missing, invalid,
or non-boolean `anonymizeApplicationLogs` returns `503` with
`detail.code` `SETTINGS_INVALID`. No collection task is started in either case.

### Read progress

```bash
curl http://localhost:8000/collect/status
curl http://localhost:8000/collect/status/details
```

The response is a JSON integer from `0` to `100`. While a collection is
running, progress remains at most `99`; `100` is set only after final processing
succeeds. Collection failure never reports `100`.

### Inspect and delete collected files

```bash
curl http://localhost:8000/assessment
curl -X DELETE http://localhost:8000/assessment
```

`GET /assessment` returns a recursive JSON tree rooted at `/app/data/assessment`, returns `404` before that directory exists, and returns `409` while collection is running. `DELETE /assessment` removes every direct child of the directory, including namespace and `worknodes` directories.

If anonymization fails or a guarded collection is interrupted, listing and
downloading are blocked with `503` until a successful anonymized retry or an
explicit `DELETE /assessment`. The persistent guard survives API restarts and
never exposes the original log bytes.

`GET /collect/status/details` returns `state` (`idle`, `running`, `completed`, or
`failed`), `progress` (0–100), and `error` (`null` or an object with `code` and
`message`). The existing `/collect/status` endpoint continues to return an integer.

### Download collected files

```bash
curl -fOJ http://localhost:8000/assessment/download
```

`GET /assessment/download` returns a ZIP snapshot containing all collected
files. The response is `application/zip` and uses a timestamped
`assessment-<timestamp>.zip` filename. The archive is removed from temporary
storage after the response is sent.

The download is unavailable when a collection is running, when the assessment
directory does not exist, or when it contains no regular files. Dashboard
clients should inspect `detail.code` in non-2xx responses:

| HTTP status | Error code | Dashboard action |
| --- | --- | --- |
| `409` | `ASSESSMENT_COLLECTION_RUNNING` | Keep polling `/collect/status`; enable download after the collection finishes. |
| `404` | `ASSESSMENT_NOT_FOUND` | Ask the user to start a collection. |
| `422` | `ASSESSMENT_EMPTY` | Show that the dump has no downloadable content. |
| `500` | `ASSESSMENT_INVALID_PATH` | Show a configuration error; `/app/data/assessment` is not a directory. |
| `500` | `ASSESSMENT_DOWNLOAD_FAILED` | Show that archive generation failed and allow a retry. |

Error bodies use this shape:

```json
{
  "detail": {
    "code": "ASSESSMENT_EMPTY",
    "message": "Assessment directory contains no files to download"
  }
}
```

## Development & Testing

Install dependencies and start the API:

```bash
python3 -m pip install -r requirements.txt
python3 src/api.py
```

The health endpoint works from a repository checkout. Collection endpoints invoke absolute paths (`/app/run-ocp.sh` and `/app/collectors/...`), so collection through the API requires the container layout or equivalent files mounted at `/app`. For a checkout, use `run-ocp.sh` directly or run the API from an image built with the `Containerfile`.

### Sanitization and Data Handling

Secret-manifest removal, private-key redaction, and application-log
anonymization are separate operations:

- `oc_remove_secret_manifests.sh` removes YAML files whose `kind` is `Secret`,
  redacts PEM private-key blocks, and removes files when a key cannot be redacted.
  `--dry-run` reports private-key and Secret matches without changing files.
- `src/anonymization.py --logs-only` processes only application `.log` files
  under `apps/*/pod-logs`. It uses atomic replacements, creates no backups, and
  marks the assessment as blocked if processing fails.
- `src/anonymization.py` can still be run manually for a copied or reviewed
  directory. Manual directory processing supports optional backups and does not
  change YAML or JSON files:

```bash
python3 src/anonymization.py /app/data/assessment --backup
python3 src/anonymization.py --logs-only /app/data/assessment
```

When `anonymizeApplicationLogs` is `false`, collection does not run this
application-log anonymization pass. Independent Secret removal and PEM
private-key redaction remain active. The anonymizer applies regular expressions
for identifiers and contact data, tokens and API keys, certificates and private
keys, and common infrastructure or banking fields. Regex-based masking is not a
guarantee that all sensitive data has been removed.

### External AI Artifact Boundary

Harvester does not read cloud-provider credentials, acquire provider/API keys,
contact LLM or inference APIs, or require any provider network access.
Collection remains usable independently of external analysis. Sanitized
manifests, metadata, certificate evidence and sampled pod logs are files
written to the assessment storage boundary; `KubeOptix Analyzer` must perform
its own final data-minimization review and obtain explicit, user-visible
authorization before transmitting artifacts to a selected external provider.
Provider selection and outbound inference are outside the Harvester process.

The supported sanitizers cover Secret manifests, PEM private keys, common
provider-key formats, bearer/JWT values, log credential fields, and selected
PII patterns. They are deterministic cleanup aids, not a disclosure guarantee.
Known blind spots include custom secret names, organization-specific identifiers,
unlabelled credentials, unknown key formats, encoded or compressed values,
free-text secrets, and PII that does not match a configured pattern. Review
artifacts with the anonymizer and organizational controls before external
transmission.

### OpenShift Deployment

The example values file is configured for a `shiftwise-ai` namespace, a `10Gi` PVC, a `ClusterIP` service on port `8000`, and a service account with the `cluster-reader` cluster role plus permission to list Secrets, supported network isolation resources, SCCs, and RBAC resources. A separate chart-managed cluster role grants `get` and `list` on the additional resource types collected by the namespace collector, across all namespaces. Review this cluster-wide access before deployment. Setting `rbac.createClusterRoleBinding=false` disables the bindings and chart-managed roles; provide the necessary permissions separately.

### Helm only

```bash
helm upgrade --install kubeoptix-harvester ./helm/kubeoptix-harvester \
  -n shiftwise-ai --create-namespace \
  -f ./helm/kubeoptix-harvester/values.example.yaml
```

The chart can create the namespace, `ImageStream`, `BuildConfig`, service account, optional cluster roles and bindings, `StatefulSet`, `Service`, and PVC. Set `build.sourceSecret.create=true` and provide the Git username/token when the source repository is private.

### Installation helper

`install.sh` requires a values file, validates `oc` and Helm, creates the target namespace when needed, installs the build resources, starts and waits for an OpenShift build, deploys the workload, waits for the StatefulSet rollout, and performs cleanup of completed builds, completed pods, unused release ConfigMaps, and unused release Secrets.

```bash
./install.sh -f ./helm/kubeoptix-harvester/values.example.yaml
./install.sh -f values.yaml --skip-cleanup
./install.sh -f values.yaml --cleanup-dry-run
BUILD_FROM_LOCAL=true ./install.sh -f values.yaml
```

Useful environment variables are `RELEASE`, `NS`, `CHART_PATH`, `WAIT_TIMEOUT`, `BUILD_FROM_LOCAL`, `POST_INSTALL_CLEANUP`, and `CLEANUP_DRY_RUN`. With `BUILD_FROM_LOCAL=true`, the helper starts the BuildConfig with `--from-dir=.`; otherwise it uses `build.source.gitUri` and `build.source.gitRef`.

### Configuration Reference

| Setting | Example default | Purpose |
|---|---|---|
| `namespace.name` | `shiftwise-ai` | OpenShift project/namespace |
| `build.enabled` | `true` | Creates the ImageStream and BuildConfig |
| `build.source.gitUri` | Repository URL | Git source for the build |
| `build.source.gitRef` | `feature/ocp` | Git branch or ref |
| `service.api.port` | `8000` | Service port |
| `persistence.size` | `10Gi` | PVC capacity |
| `persistence.accessModes` | `ReadWriteMany` | PVC access mode; requires a storage backend that supports RWX |
| `persistence.mountPath` | `/app/data` | Application data mount |
| `scalePolicy.maxReplicas` | `1` | Maximum replicas configured by the chart policy |
| `podEnv.HOME` | `/tmp` | Writable home directory in the container |
| `podEnv.KUBECONFIG` | `/tmp/.kube/config` | Kubeconfig path used by CLI tooling |
| `podEnv.configurationsServiceUrl` | `http://kubeoptix-configurations:8080` | In-cluster Configurations service base URL |
| `podEnv.configurationsSettingsTimeoutSeconds` | `5` | `GET /system-settings` timeout |
| `LOG_LEVEL` | `INFO` | Python logging level |
| `--tail-lines` | `300` | Maximum pod log lines per pod |

The service-account token is used by the example startup script to run `oc login` against the in-cluster Kubernetes API. Review the granted RBAC permissions before deploying to a production cluster.

### Troubleshooting

- `oc whoami` fails: authenticate to the intended cluster and verify the current context.
- Permission errors during collection: grant the service account read access to the required resources and logs; worker-node collection additionally requires node read access.
- `POST /collect` returns `409`: another collection is running; poll `/collect/status` until it finishes.
- `POST /collect` returns `503/SETTINGS_UNAVAILABLE`: verify the Configurations
  service and `/system-settings` endpoint.
- `POST /collect` returns `503/SETTINGS_INVALID`: verify that
  `anonymizeApplicationLogs` is present and is a JSON boolean.
- `/assessment` or `/assessment/download` returns `503` with an anonymization
  or interruption error: rerun with anonymization enabled or use
  `DELETE /assessment` to perform explicit cleanup.
- `GET /assessment` returns `404`: no collection has created `/app/data/assessment` yet.
- The API reports `run-ocp.sh not found`: the service is running outside the expected `/app` image layout; use the container image or run the wrapper directly from the checkout.
- Use `run-ocp.sh` for direct collection. `run.sh` is a legacy wrapper and currently references `VENV_DIR` while its declaration is disabled.
- A private Git build fails: configure `build.sourceSecret` with credentials that can read the repository, or use `BUILD_FROM_LOCAL=true` from the workspace.
- The PVC cannot mount: verify the storage class and that the configured access mode is supported by the cluster.

## Contributing

Contributions are welcome. Read the repository's [CONTRIBUTING.md](CONTRIBUTING.md) before submitting a pull request.

## Security

> [!WARNING]
> Collection may read sensitive cluster resources, including Secrets. Secret manifests are removed and PEM private-key blocks are redacted before collected namespace artifacts are retained. ConfigMaps and Route manifests may still contain other sensitive data. Active TLS Route probes run by default; only collect from namespaces and endpoints for which you are authorized.

The collection flow removes Secret manifests and redacts PEM private keys automatically. Other sensitive values may still be present; review artifacts and use the anonymizer where appropriate. Regex-based anonymization is not a guarantee that all sensitive data has been removed. Do not report vulnerabilities through public issues; contact project maintainers through a private channel.

## License

This project is licensed under the [Apache License 2.0](LICENSE).

