# Run the platform on Ubuntu

[Overview](../README.md) · [Architecture](architecture.md) · [Control tests](verification.md) · [Troubleshooting](runbook.md)

Use a disposable Linux x86-64 machine with a **local Docker Engine**. The lab creates a privileged kind node container, copies a benchmark into that node and mounts the audit policy read-only. Use a trusted checkout and a dedicated development host. You do not need an AWS account, an existing cluster, a registry login or a Vault token.

## 1. Prepare the host

The reference environment is Ubuntu 24.04 on AMD64. A practical starting budget is 4 CPUs, 8 GiB of RAM and 15 GiB of free disk. Install [Docker Engine](https://docs.docker.com/engine/install/ubuntu/) and [Go](https://go.dev/doc/install) using their official guides. Match the Go version in [CI](../.github/workflows/verify.yml) for comparable scan results. You need a working C compiler for the race detector.

```bash
sudo apt-get update
sudo apt-get install -y git curl ca-certificates jq openssl python3 build-essential
uname -sm
docker info --format '{{.ServerVersion}}'
go version
git clone https://github.com/Suffyan-Ali/kubernetes-security-devsecops.git
cd kubernetes-security-devsecops
git status --short
```

Run subsequent commands from this directory as the same user. Confirm Docker points to the dedicated local host. Start with a clean Git tree because the image tag records the current commit. Tool downloads, image pulls and vulnerability database updates require internet access.

## 2. Exercise policy without a cluster

```bash
bash tools.sh
bash lab.sh check
```

[tools.sh](../tools.sh) verifies each download against a pinned SHA-256 value and extracts tools into `.tools/`. Inspect the script before running it. The first check runs Go vet and race tests, Python unit tests, a Falco audit replay with synthetic events, and a Kyverno CLI evaluation of five Pod fixtures. No Kubernetes API is needed here.

Look for `PASS Kyverno CLI`. Inspect the single field that distinguishes a permitted Pod from a rejected one.

```bash
diff -u build/valid.json build/writable.json || test "$?" -eq 1
```

The object name also changes to identify the fixture. The writable container fails the explicit root filesystem rule.

## 3. Build the image and create the cluster

```bash
bash lab.sh up
bash lab.sh k get nodes
bash lab.sh k -n parcel get pods --show-labels
bash lab.sh k -n vault-lab get pods
```

The script builds a static Go binary and a scratch image, scans it with Trivy and generates a CycloneDX inventory. Once the image passes, it creates a randomly named kind cluster and preloads that same image. It configures API auditing, installs policies, starts Vault over TLS, creates a synthetic KV entry and revokes the bootstrap root token. The application must read the entry before it becomes Ready.

Expect one Ready node, three Ready Pods in `parcel` and a Ready `vault` Pod in `vault-lab`. Use `bash lab.sh k` for every cluster command. It points kubectl to the lab kubeconfig. Keep `.state/` private and never commit it.

## 4. Observe the difference between two clients

```bash
bash lab.sh k -n parcel exec partner -- /parcel probe
bash lab.sh k -n parcel exec visitor -- /parcel probe
```

Run these individually. On a fresh cluster the partner prints `version=1`. The visitor should time out with a nonzero exit. Both use the same binary and Service address. Only the approved client matches the API ingress rule. A backend error or a missing Service address is a different failure and will fail verification.

## 5. Run the live checks

```bash
bash lab.sh verify
cat build/evidence.md
bash lab.sh k -n parcel exec partner -- /parcel probe
```

The verifier checks server-side admission, API permissions, matching audit events, network access and secret rotation. It then runs the CIS assessment inside the kind node. The first successful rotation should produce `version=2`. Run `verify` again to exercise another rotation. The [verification guide](verification.md) explains the expected failures and how to review the report.

## 6. Remove the lab

```bash
bash lab.sh down
.tools/kind get clusters
```

Run cleanup even if setup or verification fails. Confirm the recorded `parcel-` cluster is gone. This removes the cluster and its local identity files. Downloaded tools, generated reports, Docker images and caches remain for local review. Vault data is held in memory and is lost when Vault stops. A new demonstration starts with `bash lab.sh up`.

For a stalled setup, [collect the safe diagnostics](runbook.md) before cleanup. Do not include raw kubeconfigs, tokens, private keys or full audit records in an issue.
