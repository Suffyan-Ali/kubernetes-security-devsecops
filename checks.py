"""Run policy, identity, networking and detection checks on a disposable kind cluster."""
from base64 import b64decode
from collections import Counter
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from workload import fixtures, pod, service

ROOT = Path(__file__).resolve().parent
STATE = ROOT / ".state"
BUILD = ROOT / "build"
RULES = ROOT / "policies"
TOOLS = ROOT / ".tools"
SAMPLE = "parcel.local/api:rev-0123456789ab"
MESSAGES = {"writable": "read-only root", "automatic-token": "token automount opt-out",
            "wrong-image": "preloaded revision", "writable-init": "read-only root",
            "psa": "violates PodSecurity"}
observations = []


def report(name, result):
    observations.append((name, result))
    print(f"PASS {name} — {result}", flush=True)


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def run(*args, body=None, check=True, timeout=45):
    result = subprocess.run(args, capture_output=True, text=True, input=body, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{args[0]} failed: {result.stderr[-750:]}")
    return result


def kind_config():
    # kind v0.33 selects its kubeadm v1beta3 template for Kubernetes 1.35.
    patch = """kind: ClusterConfiguration
apiVersion: kubeadm.k8s.io/v1beta3
apiServer:
  extraArgs:
    audit-policy-file: /etc/parcel/audit.yaml
    audit-log-path: /var/log/parcel/audit.log
    audit-log-maxsize: "5"
    audit-log-maxbackup: "2"
  extraVolumes:
    - name: audit-policy
      hostPath: /etc/parcel/audit.yaml
      mountPath: /etc/parcel/audit.yaml
      readOnly: true
      pathType: File
    - name: audit-output
      hostPath: /var/log/parcel
      mountPath: /var/log/parcel
      readOnly: false
      pathType: DirectoryOrCreate
"""
    return {"kind": "Cluster", "apiVersion": "kind.x-k8s.io/v1alpha4", "nodes": [
        {"role": "control-plane", "kubeadmConfigPatches": [patch], "extraMounts": [
            {"hostPath": str(RULES / "audit.yaml"), "containerPath": "/etc/parcel/audit.yaml",
             "readOnly": True}]}]}


def offline():
    BUILD.mkdir(exist_ok=True)
    for name, obj in fixtures(SAMPLE).items():
        if name == "psa":
            continue  # only the live Pod Security Admission controller evaluates this case
        file = BUILD / (name + ".json")
        file.write_text(json.dumps(obj, indent=2))
        p = run("kyverno", "apply", RULES / "admission.yaml", "-r", file, check=False)
        text = p.stdout + p.stderr
        if name == "valid":
            require(p.returncode == 0 and "pass: 1, fail: 0" in text, "valid fixture did not pass")
        else:
            require(p.returncode == 1 and "fail: 1" in text and MESSAGES[name] in text,
                    f"unexpected Kyverno response for {name}: {text[:350]}")
    report("Kyverno CLI", "one allowed Pod and four correct policy denials")


def wait(label, callback, seconds=75):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = callback()
        if result:
            return result
        time.sleep(2)
    raise RuntimeError("Timed out: " + label)


def cluster():
    name = (STATE / "name").read_text().strip()
    require(re.fullmatch(r"parcel-[0-9a-f]{12}", name), "bad kind cluster name")
    return name


def k(*args, **kwargs):
    return run("kubectl", "--kubeconfig", STATE / "config", "--context", "kind-" + cluster(),
               "--request-timeout=20s", *args, **kwargs)


def guard():
    endpoint = k("config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}").stdout
    require(re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", endpoint), "expected a local kind API server")
    node = cluster() + "-control-plane"
    require(k("get", "nodes", "-o", "name").stdout.strip() == "node/" + node, "unexpected node")
    return endpoint


def create(obj):
    k("create", "-f", "-", body=json.dumps(obj))


def ready(ns, name, limit=180):
    def check():
        status = json.loads(k("-n", ns, "get", "pod", name, "-o", "json").stdout).get("status", {})
        return any(c["type"] == "Ready" and c["status"] == "True" for c in status.get("conditions") or [])
    wait("Ready Pod " + name, check, limit)


def request(ctx, base, path, data=None, token="", expected=(200,), vault=True):
    headers = {"Content-Type": "application/json"}
    if token:
        headers.update({"X-Vault-Token": token} if vault else {"Authorization": "Bearer " + token})
    req = Request(base + path, headers=headers, data=None if data is None else json.dumps(data).encode())
    try:
        res = urlopen(req, context=ctx, timeout=9)
    except HTTPError as err:
        res = err
    with res:
        # Never print bodies on failure. Vault errors and responses may contain private data.
        require(res.status in expected, f"{path} returned HTTP {res.status}, expected {expected}")
        content = res.read()
        payload = json.loads(content) if content else {}
        if vault:
            return payload
        audit_id = res.headers.get("Audit-ID")
        require(audit_id, "Kubernetes response is missing the Audit-ID header")
        return payload, audit_id


@contextmanager
def vault():
    with tempfile.TemporaryFile() as logfile:
        proc = subprocess.Popen(["kubectl", "--kubeconfig", str(STATE / "config"), "--context",
                                 "kind-" + cluster(), "-n", "vault-lab", "port-forward",
                                 "pod/vault", ":8200", "--address=127.0.0.1"],
                                stdout=logfile, stderr=subprocess.STDOUT)
        try:
            match = wait("Vault tunnel", lambda: re.search(rb"127.0.0.1:(\d+)", os.pread(logfile.fileno(), 2048, 0)), 20)
            base = "https://127.0.0.1:" + match[1].decode() + "/v1/"
            ctx = ssl.create_default_context(cafile=str(STATE / "tls.crt"))
            yield lambda path, *args, **kwargs: request(ctx, base, path, *args, **kwargs)
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def jwt(ns, account, audience=None):
    args = ["-n", ns, "create", "token", account, "--duration=10m"]
    if audience:
        args.append("--audience=" + audience)
    return k(*args).stdout.strip()


def configure(v):
    init = v("sys/init", {"secret_shares": 1, "secret_threshold": 1})
    root = init["root_token"]
    require(not v("sys/unseal", {"key": init["keys"][0]})["sealed"], "Vault sealed")

    def write(path, data):
        v(path, data, root, (200, 204))

    write("sys/mounts/secret", {"type": "kv", "options": {"version": "2"}})
    write("secret/data/parcel", {"data": {"key": secrets.token_hex(32)}})
    write("sys/auth/kubernetes", {"type": "kubernetes"})
    write("auth/kubernetes/config", {"kubernetes_host": "https://kubernetes.default.svc:443"})
    for role, rule, ns, sa in [("parcel", "reader", "parcel", "parcel-api"),
                                ("rotate", "writer", "vault-lab", "rotator")]:
        write("sys/policies/acl/" + rule, {"policy": (RULES / (rule + ".hcl")).read_text()})
        write("auth/kubernetes/role/" + role, {
            "bound_service_account_names": [sa], "bound_service_account_namespaces": [ns],
            "audience": "vault", "token_policies": [rule], "token_no_default_policy": True,
            "token_ttl": "60s", "token_max_ttl": "60s"})
    write("auth/token/revoke-self", {})
    report("Vault bootstrap", "TLS, KV v2 and scoped roles enabled. Initial root token revoked")


def audit_preflight():
    pod = json.loads(k("-n", "kube-system", "get", "pod",
                       "kube-apiserver-" + cluster() + "-control-plane", "-o", "json").stdout)
    flags = set(pod["spec"]["containers"][0]["command"])
    required = {"--audit-policy-file=/etc/parcel/audit.yaml",
                "--audit-log-path=/var/log/parcel/audit.log"}
    require(required <= flags, "audit flags missing from the API server. Check the kind kubeadm template version")
    report("API server", "audit policy and log path verified on the running control plane")


def install(image):
    audit_preflight()
    for file in ("access.yaml", "admission.yaml", "binding.yaml", "network.yaml"):
        k("apply", "-f", RULES / file)
    k("-n", "vault-lab", "create", "secret", "tls", "vault-tls",
      "--cert=" + str(STATE / "tls.crt"), "--key=" + str(STATE / "tls.key"))
    k("-n", "vault-lab", "create", "configmap", "vault-server", "--from-file=" + str(RULES / "vault.hcl"))
    k("-n", "parcel", "create", "configmap", "vault-ca", "--from-file=ca.crt=" + str(STATE / "tls.crt"))
    create(service("vault", "vault-lab", 8200))
    create(pod("vault", image))
    ready("vault-lab", "vault")
    with vault() as v:
        configure(v)
    create(service("parcel-api", "parcel", 8080))
    for name in ("parcel-api", "partner", "visitor"):
        create(pod(name, image))
    for name in ("parcel-api", "partner", "visitor"):
        ready("parcel", name)
    report("Workload", "Vault, API and both test clients are ready")


def admission(image):
    for name, body in fixtures(image).items():
        p = k("create", "--dry-run=server", "-f", "-", body=json.dumps(body), check=False)
        if name == "valid":
            require(p.returncode == 0, p.stderr)
        else:
            require(p.returncode != 0 and MESSAGES[name] in p.stderr, f"Unexpected admission result: {name}: {p.stderr[:350]}")
    report("Server-side admission", "one accepted control, four CEL denials and one Restricted PSA denial")


def access(endpoint):
    ca = k("config", "view", "--minify", "--raw", "-o",
           "jsonpath={.clusters[0].cluster.certificate-authority-data}").stdout
    ctx = ssl.create_default_context(cadata=b64decode(ca).decode())
    token = jwt("parcel", "observer")
    base = endpoint + "/api/v1/namespaces/parcel/"
    info, allowed_id = request(ctx, base, "configmaps/release", token=token, vault=False)
    require(info["data"]["channel"] == "lab", "observer could not read the release")
    # The sentinel Secret deliberately does not exist. The API must reject before lookup.
    denied, denied_id = request(ctx, base, "secrets/sentinel", token=token, vault=False, expected=(403,))
    require(denied["reason"] == "Forbidden", "expected a genuine RBAC denial")
    for verb, resource, sa in [("list", "configmaps", "observer"), ("patch", "pods", "observer"),
                               ("get", "secrets", "parcel-api"), ("list", "pods", "parcel-api")]:
        p = k("-n", "parcel", "auth", "can-i", verb, resource,
              "--as=system:serviceaccount:parcel:" + sa, check=False)
        require(p.returncode == 1 and p.stdout.strip() == "no", "unexpected RBAC grant or evaluation error")
    require(allowed_id != denied_id, "duplicate API audit IDs")
    report("Least privilege", "named ConfigMap read succeeded, sentinel read returned 403, four excess permissions denied")
    return {allowed_id: 200, denied_id: 403}


def probe(name):
    return k("-n", "parcel", "exec", name, "--", "/parcel", "probe", check=False)


def version(name="partner"):
    p = probe(name)
    m = re.fullmatch(r"version=(\d+)", p.stdout.strip())
    return int(m[1]) if p.returncode == 0 and m else 0


def denied():
    p = probe("visitor")
    return p.returncode != 0 and p.stdout.strip() == "network timeout"


def network():
    expected = wait("approved client", version)
    wait("initial block", denied, 35)
    try:
        k("-n", "parcel", "label", "pod", "visitor", "access=approved", "--overwrite")
        wait("temporary approval", lambda: version("visitor") == expected, 40)
    finally:
        k("-n", "parcel", "label", "pod", "visitor", "access=unapproved", "--overwrite")
    wait("revocation", denied, 35)
    require(version() == expected, "approved control failed after revocation")
    report("NetworkPolicy", "same visitor blocked, allowed, then blocked again. Partner still reached API")


def app_identity():
    data = json.loads(k("-n", "parcel", "get", "pod", "parcel-api", "-o", "json").stdout)
    return data["metadata"]["uid"], data["status"]["containerStatuses"][0]["restartCount"]


def rotate():
    before = app_identity()
    previous = version()
    require(previous > 0, "missing version before rotation")
    with vault() as v:
        def login(role, ns, name):
            return v("auth/kubernetes/login", {"role": role, "jwt": jwt(ns, name, "vault")})["auth"]["client_token"]
        reader = login("parcel", "parcel", "parcel-api")
        writer = login("rotate", "vault-lab", "rotator")
        v("secret/data/other", token=reader, expected=(403,))
        v("secret/data/parcel", {"data": {"key": secrets.token_hex(32)}}, reader, (403,))
        v("secret/data/parcel", token=writer, expected=(403,))
        current = v("secret/data/parcel", {"options": {"cas": previous},
                                          "data": {"key": secrets.token_hex(32)}}, writer)["data"]["version"]
    require(current == previous + 1, "rotation was not sequential")
    wait("live rotation", lambda: version() == current)
    require(before == app_identity(), "API Pod was replaced or restarted")
    report("Vault policy and refresh", f"three forbidden operations denied, KV version {previous} to {current} without a Pod restart")


def falco(path):
    # Use the audit event source only. No kernel module or host process inspection.
    config = {"rules_files": [str(RULES / "falco.yaml")],
              "plugins": [{"name": "k8saudit", "library_path": str(TOOLS / "libk8saudit.so"),
                           "init_config": "", "open_params": str(path)}],
              "load_plugins": ["k8saudit"], "plugins_hostinfo": False,
              "json_output": True, "stdout_output": {"enabled": True},
              "webserver": {"enabled": False}, "log_syslog": False, "log_stderr": True}
    file = BUILD / "falco.yaml"
    file.write_text(json.dumps(config))
    output = run(TOOLS / "falco", "-c", file, "--disable-source", "syscall", "-U").stdout
    return [json.loads(line) for line in output.splitlines() if line.lstrip().startswith("{")]


def detect(node, requests):
    def completed():
        # The rotating log may not exist until the first selected request completes.
        result = run("docker", "exec", node, "cat", "/var/log/parcel/audit.log", check=False)
        if result.returncode and "No such file or directory" in result.stderr:
            return None
        require(result.returncode == 0, "cannot read the kind API audit log")
        rows = (json.loads(line) for line in result.stdout.splitlines() if line.strip())
        events = [e for e in rows if e["auditID"] in requests and e["stage"] == "ResponseComplete"]
        if len(events) < len(requests):
            return None
        require(len(events) == len(requests) and
                {e["auditID"]: e["responseStatus"]["code"] for e in events} == requests,
                "audit response IDs or codes differ from live API requests")
        return events

    events = wait("audit records", completed, 30)
    require(all(e["level"] == "Metadata" and "requestObject" not in e and "responseObject" not in e
                for e in events), "audit log scope changed")
    path = STATE / "events.jsonl"
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    expected = {e["auditID"] for e in events if e["responseStatus"]["code"] == 403
                and e["objectRef"]["resource"] == "secrets" and e["objectRef"]["name"] == "sentinel"}
    alerts = falco(path)
    actual = {a["output_fields"]["ka.auditid"] for a in alerts if a["rule"] == "Parcel secret access denied"}
    require(expected and expected == actual and len(alerts) == len(expected), "Falco alert correlation failed")
    report("Falco audit detection", f"{len(alerts)} denied Secret read detected, normal ConfigMap access remained quiet")


def benchmark_counts(raw):
    controls = json.loads(raw)["Controls"]
    require(len(controls) == 3 and {group["node_type"] for group in controls} == {"master", "node", "etcd"},
            "incomplete benchmark targets")
    counts = Counter()
    for group in controls:
        statuses = [test["status"] for section in group["tests"] for test in section.get("results") or []]
        require(statuses and set(statuses) <= {"PASS", "FAIL", "WARN", "INFO"}, "invalid benchmark results")
        counts.update(statuses)
    require(counts["PASS"] + counts["FAIL"] > 0, "no evaluated benchmark tests")
    return counts


def benchmark(node):
    # Execute the pinned tool on the disposable node's filesystem, outside the /tmp tmpfs.
    directory = "/opt/parcel-bench"
    binary = directory + "/kube-bench"
    cfg = directory + "/cfg"
    run("docker", "exec", node, "mkdir", "-p", directory)
    run("docker", "cp", str(TOOLS / "bench") + "/.", node + ":" + directory + "/")
    run("docker", "exec", node, "test", "-r", cfg + "/config.yaml")
    version = run("docker", "exec", node, binary, "version")
    require(version.stdout.strip() == "0.17.0", "unexpected kube-bench version")
    print("Running kube-bench 0.17.0 on the disposable node", flush=True)
    result = run("docker", "exec", node, binary, "run", "--config-dir", cfg,
                 "--config", cfg + "/config.yaml", "--benchmark", "cis-2.0",
                 "--targets", "master,node,etcd", "--json", "--exit-code", "0",
                 timeout=160, check=False)
    if result.returncode:
        reason = (result.stderr or result.stdout).strip().splitlines()
        message = reason[0][:200] if reason and not reason[0].startswith("{") else "no diagnostic"
        raise RuntimeError(f"kube-bench exited {result.returncode}: {message}")
    raw = result.stdout
    counts = benchmark_counts(raw)
    (BUILD / "kube-bench.json").write_text(raw)
    summary = ", ".join(f"{x} {counts[x]}" for x in ("PASS", "FAIL", "WARN", "INFO"))
    print("ASSESSMENT", summary, flush=True)
    observations.append(("kube-bench CIS 2.0 assessment", summary + ". Findings are reported separately from CI gates."))


def verify(endpoint, image):
    node = cluster() + "-control-plane"
    admission(image)
    requests = access(endpoint)
    detect(node, requests)
    network()
    rotate()
    benchmark(node)
    (BUILD / "evidence.md").write_text(
        "## Kubernetes security checks\n\n| Control | Observed result |\n| --- | --- |\n" +
        "".join(f"| {name} | {result} |\n" for name, result in observations) +
        "\nThis disposable kind assessment does not certify a production cluster.\n")


def main(action):
    os.chdir(ROOT)
    os.umask(0o077)
    if action == "kind":
        print(json.dumps(kind_config()))
    elif action == "offline":
        offline()
    elif action in ("install", "verify"):
        endpoint = guard()
        image = (STATE / "image").read_text().strip()
        if action == "install":
            install(image)
        else:
            verify(endpoint, image)
    else:
        raise SystemExit("Use bash lab.sh check|up|verify|down")


if __name__ == "__main__":
    main(sys.argv[1])
