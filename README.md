# Kubernetes Security & DevSecOps Platform

[![Security verification](https://github.com/Suffyan-Ali/kubernetes-security-devsecops/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/Suffyan-Ali/kubernetes-security-devsecops/actions/workflows/verify.yml)

**Project 05 of 10 · Suffyan Ali · Kubernetes engineering portfolio**

Can a service load a new credential while it stays online? Can a release observer read one setting without gaining access to Secrets? Can you prove that a denied request produced the right alert?

This project answers those questions with a Go service, two test clients, HashiCorp Vault and a disposable Kubernetes cluster. A single verification command exercises the controls and produces an evidence table. Every sensitive value used in the exercise is generated for that run.

[Run the lab](docs/quickstart.md) · [Explore the architecture](docs/architecture.md) · [Read the tests](docs/verification.md) · [Troubleshoot](docs/runbook.md)

![Parcel network boundary and live access test. The approved client reads the version, while the visitor times out until temporarily approved.](docs/traffic.svg)

## The demonstration

1. **Prove isolation.** Two clients use the same binary and Service address. One can read the API's readiness response. The other times out. The verifier temporarily approves the visitor, confirms access, revokes it and checks that the partner still works.
2. **Rotate a credential.** A Vault writer updates one KV v2 entry using compare-and-set. The application observes the new version through a separate reader identity. The test checks both the Pod UID and container restart count. The response never includes the credential.
3. **Investigate a denial.** An observer reads a named ConfigMap, then receives HTTP 403 when requesting a sentinel Secret. The verifier matches the API response's audit ID to a Falco warning and checks that the allowed request stays quiet.

## What the pipeline tests

| Control | What is exercised | Implementation |
| --- | --- | --- |
| Supply chain | Build a scratch image, gate on HIGH and CRITICAL vulnerabilities, produce a CycloneDX SBOM | [Dockerfile](Dockerfile) · [Trivy commands](lab.sh) |
| Admission | Kyverno CLI checks the native CEL policy offline. Server-side dry-runs check the binding and Restricted Pod Security Admission | [Policy](policies/admission.yaml) · [Fixtures](workload.py) |
| Least privilege | Named ConfigMap read, real forbidden Secret request and four denied authorization reviews | [RBAC](policies/access.yaml) |
| Segmentation | Default deny in the application namespace, scoped DNS and Vault access, visitor approval and revocation | [NetworkPolicy](policies/network.yaml) |
| Secret delivery | Projected JWT, TLS, short-lived Vault tokens, separate ACLs and readiness expiry | [Go service](main.go) · [Reader](policies/reader.hcl) · [Writer](policies/writer.hcl) |
| Detection | Replay live API audit metadata through the Falco k8saudit plugin and match individual events | [Audit policy](policies/audit.yaml) · [Falco rule](policies/falco.yaml) |
| Node assessment | Run kube-bench CIS 2.0 checks for the control plane, node and etcd | [Verifier](checks.py) · [Review findings](docs/runbook.md#reviewing-a-benchmark-result) |

## Run it

Use a dedicated Ubuntu x86-64 development host with local Docker, Go, Python 3 and the [prerequisites](docs/quickstart.md). The script creates a single-node kind cluster using its own kubeconfig. No cloud credentials or pre-existing workloads are required.

```bash
git clone https://github.com/Suffyan-Ali/kubernetes-security-devsecops.git
cd kubernetes-security-devsecops
bash tools.sh
bash lab.sh check
bash lab.sh up
bash lab.sh verify
cat build/evidence.md
```

Inspect the new KV version before cleanup.

```bash
bash lab.sh k -n parcel exec partner -- /parcel probe
bash lab.sh down
```

Run `bash lab.sh down` even if a step fails. The [operations guide](docs/runbook.md) covers failed downloads, admission errors, readiness, network tests and audit collection.

## A failure this lab catches

A valid policy file can exist on disk while the API server has no audit flags. The [kind v0.33.0 template selection](https://github.com/kubernetes-sigs/kind/blob/v0.33.0/pkg/cluster/internal/kubeadm/config.go#L673-L679) uses kubeadm v1beta3 for this Kubernetes 1.35.8 node. The launcher checks the running API server's command before installing the workload. The verifier then requires the two current response IDs in the audit log. These checks distinguish a configuration error from a delay in log delivery.

## How to judge a result

Open [GitHub Actions](https://github.com/Suffyan-Ali/kubernetes-security-devsecops/actions/workflows/verify.yml), select a completed run and read the summary. The [workflow](.github/workflows/verify.yml) runs the same checks on pushes to main, pull requests and manual dispatches. The runner has read-only repository permissions. No deployment credentials are required.

**A green run means the control tests passed and the benchmark produced a usable report.** Individual CIS failures and warnings remain visible for review. This is a single-node security lab with ephemeral Vault storage and audit event replay. The [production hardening plan](docs/runbook.md#before-production) explains the remaining trust assumptions and operational work.

## Portfolio

[01 · EKS infrastructure](https://github.com/Suffyan-Ali/aws-eks-terraform-platform) · [02 · CI/CD and GitOps](https://github.com/Suffyan-Ali/kubernetes-gitops-cicd) · [03 · Troubleshooting](https://github.com/Suffyan-Ali/kubernetes-troubleshooting-labs) · [04 · Observability](https://github.com/Suffyan-Ali/kubernetes-observability-stack) · [Suffyan Ali](https://github.com/Suffyan-Ali)
