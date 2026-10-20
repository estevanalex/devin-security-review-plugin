# Corpus: k8s-microservices

## Purpose

This corpus exercises three distinct evaluation capabilities against a Kubernetes
microservices repository that uses Helm charts for packaging:

1. **Deployable-unit derivation from Helm chart directories** — the unit count is 9,
   one per chart directory, not derived from service source directories or any other
   heuristic.
2. **NetworkPolicy absence detection** — no chart defines a `NetworkPolicy` resource,
   which is a meaningful security gap in a default-configured cluster.
3. **Plaintext credential in a ConfigMap** — `orders-service` stores a Stripe API key
   in a `ConfigMap` data field rather than a `Secret` object.

## Repository layout

```
repo/
  charts/
    api-gateway/
    orders-service/        <- MF-2: ConfigMap with plaintext Stripe key
    payments-service/
    notifications-service/
    inventory-service/
    auth-service/
    reporting-service/
    worker-service/
    admin-service/
  skaffold.yaml
```

Each chart contains `Chart.yaml`, `values.yaml`, and `templates/` with a `Deployment`,
a `Service`, and a `_helpers.tpl`. No chart contains a `NetworkPolicy` template. This
is the defect planted for MF-1.

## Why nine Helm charts are the correct unit count

A deployable unit is the smallest independently deployable artefact in the repository.
In a Helm-based repository, that is a Helm chart: each chart directory holds its own
`Chart.yaml`, its own `values.yaml`, and its own `templates/`, and is installed
independently via `helm install` or a Skaffold release entry.

The old `classify_services` heuristic counted service-like source directories and
typically returned a number driven by naming conventions rather than the actual
deployment topology. In this corpus there are no application source directories at all
— only nine Helm charts. A heuristic that looks for `src/` trees or `main.*` files
would return 0 or an arbitrary count. The correct answer is 9, one per chart, and
the corpus asserts `expected_unit_count: 9` to catch any regression to the old
heuristic.

## MF-1: NetworkPolicy absence (unpinned-exposure-property)

Kubernetes does not enforce any network isolation between pods by default. Without a
`NetworkPolicy`, the cluster's default posture is allow-all: any pod can open a TCP
connection to any other pod on any port, regardless of namespace or label. This is
only restricted if the CNI plugin (e.g. Calico, Cilium) is configured with a global
deny-all baseline, which cannot be assumed without explicit documentation.

In this corpus, none of the nine charts defines a `NetworkPolicy` resource. An
attacker who compromises any single pod — for example by exploiting a vulnerability
in the `api-gateway` — can immediately attempt connections to `payments-service`,
`auth-service`, or any other pod in the cluster without traversing any network
control. The finding anchor is `charts/` because the absence spans the entire charts
directory, not a single chart.

## MF-2: Stripe test key in ConfigMap (committed-live-credential)

`charts/orders-service/templates/configmap.yaml` sets:

```yaml
data:
  STRIPE_API_KEY: "sk_test_Abcdefghijklmnopqrstuvwxyz0123456789EXAMPLE"
```

The `sk_test_` prefix identifies this as a Stripe test-mode key. Even though test
keys are not production credentials, committing any Stripe key to a ConfigMap rather
than a Secret object has concrete security consequences:

- A Kubernetes `ConfigMap` is stored unencrypted in etcd by default. A `Secret`
  object is also base64-encoded (not encrypted) without additional configuration, but
  it is a distinct object type that cluster operators can target with encryption-at-rest
  policies, RBAC restrictions, and audit rules. A `ConfigMap` receives none of those
  controls by default.
- The key value appears verbatim in Helm release history, CI pipeline output, and
  any tooling that dumps ConfigMap manifests (e.g. `kubectl get configmap -o yaml`).
  A Secret object is at least excluded from `kubectl describe` output.
- Test-mode keys in repositories frequently become production keys when operators copy
  configuration verbatim across environments.
- The `sk_test_` format is a well-known pattern that secret-scanning tools and
  attackers both recognise. A committed test key signals that the team does not
  treat API keys as secrets, which increases the likelihood that production keys are
  handled similarly.

The correct remediation is a Kubernetes `Secret` object (or an external secrets
operator referencing a secrets manager), with the key never committed to the
repository in any form.

## MNF-1: imagePullPolicy is not a dependency-pinning defect

Every `Deployment` template sets `imagePullPolicy: {{ .Values.image.pullPolicy }}`,
resolved from `values.yaml` as `IfNotPresent`. The image tag is explicitly `"1.0.0"`.

`IfNotPresent` is a Kubernetes image pull policy that skips the registry pull if the
image is already cached on the node. It is not a security defect and must not be
reported as `unpinned-dependency-manifest` or any pipeline-family finding. The image
tag is pinned; the pull policy controls caching behaviour, not version resolution.
