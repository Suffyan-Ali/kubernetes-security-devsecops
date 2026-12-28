# Operations and troubleshooting

[Overview](../README.md) · [Quickstart](quickstart.md) · [Architecture](architecture.md) · [Test design](verification.md)

## First response

Start at the first failed step. Check the cluster identity before collecting evidence. These commands read only object status, labels and event messages. Review output before sharing it.

```bash
cat .state/name
bash lab.sh k get nodes
bash lab.sh k -n parcel get pods -o wide --show-labels
bash lab.sh k -n vault-lab get pod vault
bash lab.sh k -n parcel get events --sort-by=.metadata.creationTimestamp | tail -20
```

Never paste a raw kubeconfig, token, private key, audit record or secret value into an issue. Do not run the bootstrap under shell tracing. Use a clean clone on a dedicated host if the workspace or Docker daemon may be compromised.

## Installation or build failure

| Symptom | Check | Recovery |
| --- | --- | --- |
| Tool checksum mismatch | Which download failed, host architecture and network path | Stop. Compare the pinned hash with an independently verified upstream release. Update the version and checksum together and rerun `check` |
| Docker cannot connect | `docker context show` and `docker info` | Use the intended local development daemon with permission to create kind containers |
| Go race detector cannot compile | `go version` and `cc --version` | Install the toolchain used by CI and Ubuntu build tools |
| Trivy fails or no inventory appears | Check database download errors and inspect `build/trivy.json` locally | Fix connectivity or rebuild with a patched toolchain. Do not suppress findings to make CI pass |
| `Lab already exists` | Compare `.state/name` with `.tools/kind get clusters` | Finish verification, or clean up the recorded lab before another `up` |
| `ErrImageNeverPull` | Compare the image in `.state/image` with Pod events | Recreate the lab from a clean Git revision and let kind preload the scanned image |

## API is Running but not Ready

```bash
bash lab.sh k -n parcel get endpointslices -l kubernetes.io/service-name=parcel-api
bash lab.sh k -n vault-lab get endpointslices -l kubernetes.io/service-name=vault
bash lab.sh k -n parcel logs parcel-api --tail=10
bash lab.sh k -n vault-lab get pod vault -o jsonpath='{.status.containerStatuses[0].restartCount}'
openssl x509 -in .state/tls.crt -noout -dates -ext subjectAltName
```

1. Verify that `vault` has a reachable endpoint on port 8200. Its TCP readiness probe establishes that the listener started. Vault can still be sealed or uninitialized.
2. If the Vault container restarted, rebuild the lab. This configuration intentionally loses in-memory data on restart. The one-day TLS certificate also makes a fresh lab appropriate after expiry.
3. Check both namespaces' policies and the role bindings. The API needs DNS and Vault egress. Vault needs API access for TokenReview. Check that the projected audience and role both say `vault`.
4. The API logs a generic refresh error to avoid disclosing response data. It may serve the previous version for up to 20 seconds after the last successful read. Once stale, it returns 503 until it refreshes successfully.

## A negative network test fails

```bash
bash lab.sh k -n parcel get networkpolicies
bash lab.sh k -n vault-lab get networkpolicies
bash lab.sh k -n parcel get pods -L app,access
bash lab.sh k -n kube-system get daemonsets
bash lab.sh k -n parcel exec partner -- /parcel probe
```

If the partner also fails, troubleshoot the Service, readiness and endpoints first. If only the visitor succeeds unexpectedly, check its `access` label and every policy selecting either endpoint. One additional allow rule can reopen a path. Confirm that the kind networking component is healthy and policy enforcement is supported. Rerun the controlled test with fresh connections.

After an interrupted label experiment, restore the original state on **this lab only**.

```bash
bash lab.sh k -n parcel label pod visitor access=unapproved --overwrite
bash lab.sh verify
```

## An audit or RBAC check fails

```bash
bash lab.sh k -n parcel get role read-release -o yaml
bash lab.sh k -n parcel get rolebinding observer -o yaml
bash lab.sh k -n kube-system get pods -l component=kube-apiserver -o json | jq -r '.items[].spec.containers[].command[] | select(startswith("--audit-"))'
```

The observer needs one named ConfigMap GET. A 401 suggests an authentication problem. A 403 on the ConfigMap suggests an authorization problem. A 404 on the sentinel means the denial happened too late or was absent. Check the role and subject before changing grants.

The audit file can be absent until a matching request finishes. The verifier waits for the two response IDs. If it times out, verify the audit policy mount, exact subject, stage and resource filter. If the pair is present but Falco fails, run `bash lab.sh check` to separate plugin and rule failures from cluster collection. The lab uses the k8saudit source with syscalls disabled.

## Reviewing a benchmark result

Filter the report locally. Keep detailed findings and node settings off public issue threads.

```bash
jq -r '.Controls[] | .node_type as $target | .tests[].results[]? | select(.status == "FAIL") | [$target, .test_number, .test_desc, .remediation] | @tsv' build/kube-bench.json
```

For each finding, record the benchmark ID, affected component, observed setting, intended setting, owner and retest result. Verify that the tool located the right component and configuration path. For a valid finding, change the declarative configuration, recreate the node and run both the assessment and application tests. Document a reason and review date for an exception. Do not apply a benchmark recommendation blindly to a managed control plane.

## Cleanup and recovery

Use `bash lab.sh down` from the original checkout. The launcher validates a `parcel-` name with twelve hexadecimal characters before deletion. If Docker was unavailable, restore the local daemon and retry. If cluster identity is missing or ambiguous, inspect `.tools/kind get clusters` and establish ownership before deleting anything. Do not use a global Docker prune for this project.

If you suspect exposure of lab credentials, discard the disposable environment and regenerate it. The project does not require any production secrets. Any real credential introduced by mistake needs separate revocation by its owner.

## Before production

| Lab choice | Change to design and validate |
| --- | --- |
| One node and stand-alone Pods | Replicated controllers, disruption budgets, multi-node tests and failure recovery |
| Local image tag and preloading | Immutable digest references, signed provenance, admission verification and scans for all deployed images |
| Temporary Vault with one share | Durable HA storage, managed unseal, recovery controls, audited access, trusted PKI and restore testing |
| Client label and plain internal HTTP | Limit label mutation, add application authentication and mTLS, restrict Vault egress for the actual cluster |
| One audit identity and file replay | Broader high-value event coverage, protected central collection, retention, alert routing and response drills |
| CIS report on a kind node | Profile appropriate to the distribution, assigned findings and repeatable checks for accepted baselines |
