# Security architecture

[Overview](../README.md) · [Run on Ubuntu](quickstart.md) · [Test design](verification.md) · [Runbook](runbook.md)

## The scenario

An internal Parcel service needs one credential. A partner should be able to tell whether the service has loaded it. A second client must be isolated. A release observer needs one non-sensitive setting. This separation lets us ask three independent questions about a request.

| Question | Decision point | Example |
| --- | --- | --- |
| Can Kubernetes create this Pod? | Restricted Pod Security Admission and a validating admission policy | Reject a writable init container |
| Can the source exchange packets with the destination? | NetworkPolicy enforcement | Allow the approved partner to reach port 8080 |
| Can this identity perform this action? | Kubernetes RBAC or a Vault ACL | Allow a GET on one ConfigMap, or a read on one Vault path |

## Workload traffic

![Approved and unapproved clients, Parcel Pod identity, TLS connection and KV v2, with a visitor label change exercise](traffic.svg)

[workload.py](../workload.py) creates four stand-alone Pods and two ClusterIP Services. Stand-alone Pods give each test a stable name and make unintended replacement visible. Both clients run the same Go binary as the API in a different mode. The API Service is created first, so the clients can use the injected `PARCEL_API_SERVICE_HOST` without DNS access.

[network.yaml](../policies/network.yaml) starts by isolating all Pods in `parcel` in both directions. NetworkPolicy allows are additive. For a flow between isolated endpoints, the source egress rules and destination ingress rules must both allow it.

| Initiator | Destination | Allowed traffic |
| --- | --- | --- |
| `app=client` | `app=parcel-api` | TCP 8080 egress. API ingress also requires `access=approved` in the same namespace |
| Parcel API | CoreDNS in `kube-system` | UDP and TCP 53 |
| Parcel API | `app=vault` in `vault-lab` | TCP 8200 with TLS. Both namespace and Pod selectors belong to the same peer |
| Vault | Kubernetes API and DNS | Vault egress is unrestricted in this lab. The reviewer must reach the API |

This is a network boundary built on labels. Someone with permission to change arbitrary Pod labels could approve a client. The observer and application have no such grant. An operator with lab admin access runs the controlled label change. The HTTP readiness response contains only a version. Production callers would also need authenticated, encrypted requests.

## Admission and image identity

Both namespaces enforce the Restricted standard at v1.35. Every test container runs as a non-root user with the default runtime seccomp profile, all Linux capabilities dropped and privilege escalation disabled. The Pod generator sets requests and limits. Vault has writable temporary memory at `/tmp`.

[admission.yaml](../policies/admission.yaml) adds CEL checks for read-only root filesystems, explicit token automount opt-out and the preloaded revision image format with `imagePullPolicy: Never`. The rules cover app, init and ephemeral containers on matching requests. [binding.yaml](../policies/binding.yaml) selects only `parcel` and uses `Deny`. A change to a controller template would surface when it creates a Pod. CI tests Pod creation directly.

Kyverno CLI evaluates the policy offline. The Kubernetes API server enforces it natively. This avoids a separate webhook dependency. The tag identifies a local build. A trusted build host, the checked Docker image ID and a clean checkout matter because a tag pattern alone cannot establish image provenance.

## How the application gets a credential

```mermaid
sequenceDiagram
    participant A as Parcel API
    participant V as Vault
    participant K as Kubernetes API
    participant R as Rotation job
    A->>V: Login with projected JWT over TLS
    V->>K: Review JWT with reviewer identity
    K-->>V: Service account and audience
    V-->>A: 60 second reader token
    A->>V: Read parcel KV entry
    V-->>A: Synthetic value and version N
    R->>V: Authenticate as rotator
    V->>K: Review rotator JWT
    K-->>V: Verified identity
    V-->>R: 60 second writer token
    R->>V: Update only if version is N
    V-->>R: Version N plus one
    A->>V: Log in again and read current entry
    V-->>A: New value and version
```

The rotation job is a Python function on the host. It opens a short-lived loopback port-forward for administration. The application uses the ClusterIP path instead. The separate paths let the test distinguish a successful write from a successful application refresh.

1. **Bootstrap.** The launcher generates a one-day TLS certificate. The private key goes to a Kubernetes TLS Secret in `vault-lab`. Only the public certificate is projected into the API Pod. Vault uses in-memory storage, a single unseal share and no persistent recovery key. The launch process enables KV v2, seeds a random value and revokes its root token.
2. **Identity.** The Pod opts out of the default service account mount. Its projected token has a 600-second requested lifetime and the `vault` audience. Vault uses its own reviewer service account to create TokenReviews. Each Vault role binds one service account, namespace and audience.
3. **Access.** The [reader](../policies/reader.hcl) has only `read` on `secret/data/parcel`. The [writer](../policies/writer.hcl) has only `update` there. Neither inherits the Vault default policy. The writer uses compare-and-set against the last version observed by the application.
4. **Freshness.** [main.go](../main.go) re-reads the projected file on each poll, verifies the Vault TLS certificate, validates the returned value length and retains only the version and freshness deadline in application status. It waits five seconds between attempts. After 20 seconds without a good read, `/readyz` returns HTTP 503. A failing read never extends that deadline.

Short polling illustrates rotation quickly. A production design should budget authentication traffic, reuse credentials within their lease and handle renewal and backoff.

## Authorization and detection

![One granted ConfigMap read and one forbidden Secret read are correlated with the Falco result through API audit IDs](detection.svg)

[access.yaml](../policies/access.yaml) binds a Role with `resourceNames: [release]` to the observer. Its token can read `configmaps/release`. A request to a deliberately absent `secrets/sentinel` must fail at authorization. A 404 would indicate the request reached object lookup and would fail this test.

The [audit policy](../policies/audit.yaml) selects just that identity's ConfigMap and Secret GETs in `parcel`. [Falco](../policies/falco.yaml) replays newly recorded Kubernetes audit metadata through the k8saudit plugin. The test compares the exact audit IDs of the denied requests and emitted warnings. It also checks that request and response bodies are absent. This demonstrates a runtime API detection rule using file replay. It does not cover host system calls, continuous delivery of alerts or other identities.

## Trust and limitations

The developer or hosted runner controls Docker, kind, the kubeconfig and bootstrap process. The lab assumes these are trusted. A node administrator can inspect workload memory. The lab uses a single node, short-lived self-signed TLS, temporary Vault storage and a narrow audit scope. It offers no availability guarantee, backup, workload attestation or production compliance certification. See the [hardening plan](runbook.md#before-production) for next steps.

## Design references

- Kubernetes [admission policy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/), [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/), [NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/), [RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) and [auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- HashiCorp Vault [Kubernetes auth](https://developer.hashicorp.com/vault/docs/auth/kubernetes) and [versioned key-value API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2)
- [Falco Kubernetes audit plugin](https://github.com/falcosecurity/plugins/tree/main/plugins/k8saudit), [Kyverno CLI](https://kyverno.io/docs/kyverno-cli/), [Trivy image scanning](https://trivy.dev/latest/docs/target/container_image/) and [kube-bench](https://github.com/aquasecurity/kube-bench)
