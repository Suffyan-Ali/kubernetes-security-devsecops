# Reading the test evidence

[Overview](../README.md) · [Quickstart](quickstart.md) · [Architecture](architecture.md) · [Runbook](runbook.md)

Use the [workflow runs](https://github.com/Suffyan-Ali/kubernetes-security-devsecops/actions/workflows/verify.yml) to inspect a specific commit. Open the run summary for its control table and the `verify` job for individual checks. A completed run is useful only when it evaluated the revision you want to review.

## What the checks establish

| Stage | Required evidence | What would fail |
| --- | --- | --- |
| Service | Go vet, race-enabled tests, TLS fixture, freshness boundary, minimal response | Expired state still returns 200, a malformed key is accepted or a denial leaks its body |
| Pod generation | Python tests for restricted settings, token projection, image choice, selectors and cluster identity | Broad automount, a mutable fallback tag or an unexpected cluster name |
| Offline admission | Kyverno CLI accepts one control and returns the expected message for each changed Pod | A policy compilation error or a denial for a different reason |
| Image | Trivy evaluates the built image ID and recognizes the Go binary. CycloneDX lists components | A HIGH or CRITICAL finding, failed database fetch, missing target or empty inventory |
| Live admission | Six server-side dry-runs produce the specified outcomes | An unexpected admission result, even if a different control rejects the Pod |
| Kubernetes RBAC | An actual GET returns 200, another returns 403 Forbidden, four authorization reviews return no | Granting list, patch or Secret access, or confusing a missing object with a denial |
| Falco | The ID of the denied request matches the single warning. The successful read generates none | Missing audit data, stale evidence, body logging, an extra alert or an incorrect ID |
| NetworkPolicy | The same visitor times out, reads a version, then times out again. The partner still succeeds | Any unexpected success, a generic transport error or a failed positive control |
| Vault | Reader and writer receive three expected 403s. A compare-and-set write advances one version and the service follows | Read/write privilege overlap, stale delivery, a Pod replacement or a container restart |
| Benchmark | kube-bench returns parseable controls for the requested targets with evaluated checks | Failure to run the assessment or incomplete output. Individual CIS findings go to review |

## Inspect one admission decision

The first five fixtures use the same native [CEL policy](../policies/admission.yaml) with the CLI and the API server. The sixth relies on the namespace's built-in Pod Security Admission controller.

| Fixture | Deliberate difference from the allowed Pod | Expected decision |
| --- | --- | --- |
| `valid` | None | Allow |
| `writable` | Main container has a writable root filesystem | Deny by CEL |
| `automatic-token` | Enables automatic service account token mounting | Deny by CEL |
| `wrong-image` | Uses the `latest` tag | Deny by CEL |
| `writable-init` | Adds an init container with a writable root | Deny by CEL |
| `psa` | Enables privilege escalation | Deny by Restricted PSA |

After `check` and `up`, compare these commands. The second is supposed to exit unsuccessfully with a message about a read-only root filesystem. Server-side dry-run evaluates admission without persisting either Pod.

```bash
bash lab.sh k create --dry-run=server -f build/valid.json
bash lab.sh k create --dry-run=server -f build/writable.json
```

The offline sample image has a syntactically valid revision tag. Admission never starts that image. The live verification function substitutes the current revision for the same tests.

## Check role scope

Run individually. Expect `yes` for the first command and `no` for the second. The operator uses impersonation for these questions. The verifier also obtains an actual temporary token and makes two HTTPS requests to demonstrate effective authorization.

```bash
bash lab.sh k -n parcel auth can-i get configmap/release --as=system:serviceaccount:parcel:observer
bash lab.sh k -n parcel auth can-i list configmaps --as=system:serviceaccount:parcel:observer
```

The other denied reviews are observer Pod patch, application Secret get and application Pod list. The verifier never creates a Secret named `sentinel`.

## Explain the detection result

[checks.py](../checks.py) reads each HTTP response's `Audit-ID`, waits for both completed records and compares their status codes. Only the matching pair is replayed. A synthetic unit test also inserts a successful Secret read to check that the warning depends on a denied request. A separate regression test starts with no log, returns partial data with an old denial and then returns the full pair. Counting prior warnings could otherwise turn a broken test green.

On the lab host, print only aggregate event counts.

```bash
jq -s 'group_by(.responseStatus.code) | map({status: .[0].responseStatus.code, count: length})' .state/events.jsonl
```

## Review the image and node separately

```bash
jq '{image: .Metadata.ImageID, findings: ([.Results[]?.Vulnerabilities[]?] | length)}' build/trivy.json
jq '{format: .bomFormat, components: (.components | length)}' build/sbom.cdx.json
jq -r '.Controls[].tests[].results[]? | select(.status == "FAIL" or .status == "WARN") | [.test_number, .status, .test_desc] | @tsv' build/kube-bench.json
```

The Trivy result covers the **Parcel application image** with the database available at scan time. It excludes the Vault and kind base images, and the severity filter omits lower-severity findings. An SBOM is an inventory. Scanning it later can reveal newly disclosed vulnerabilities.

The CIS 2.0 assessment runs against `master,node,etcd` on one kind node. A FAIL identifies a check to investigate. A WARN calls for review, often manual. INFO supplies context. Inspect the evidence and remediation for that node before deciding applicability. Some cluster components share a host or use paths that differ from a conventional installation. The suite enforces successful assessment execution and reports findings separately. A green workflow cannot establish a CIS compliance score.

## Evidence handling

| Path | When produced | Handling |
| --- | --- | --- |
| `build/trivy.json` and `build/sbom.cdx.json` | Image build and scan | Local security inventory |
| `.state/events.jsonl` | After the two observer requests | Private metadata, removed by `down` |
| `build/kube-bench.json` | Node assessment | Keep detailed settings local |
| `build/evidence.md` | End of successful verification | Aggregate table used for the GitHub job summary |

The workflow uses read-only repository permissions and runs on a hosted Ubuntu runner. It publishes the small Markdown table to the run summary and keeps full reports off the public artifact list. Check the exit status of the current invocation before relying on a local report retained from a previous run.
