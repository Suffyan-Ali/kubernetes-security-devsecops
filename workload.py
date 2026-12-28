"""Immutable lab objects and deliberately invalid offline/server dry-run fixtures."""
from copy import deepcopy
import re

VAULT = "hashicorp/vault:2.2.3@sha256:df86384e9c87a4b5fdabfd7440a2f00ca5689cbc78742278d53900dec781bf0f"


def resource(kind, name, namespace, **body):
    return dict(apiVersion="v1", kind=kind, metadata={"name": name, "namespace": namespace}, **body)


def service(name, namespace, port):
    return resource("Service", name, namespace, spec={"selector": {"app": name},
                    "ports": [{"port": port, "targetPort": port}]})


def pod(name, image):
    vault = name == "vault"
    if not vault and not re.fullmatch("parcel[.]local/api:rev-[0-9a-f]{12}", image):
        raise ValueError("expected a local revision image")
    labels = {"app": name}
    account = {"parcel-api": "parcel-api", "vault": "reviewer"}.get(name, "default")
    c = dict(name="parcel", image=image, imagePullPolicy="Never",
             resources={"requests": {"cpu": "20m", "memory": "24Mi"},
                        "limits": {"cpu": "500m", "memory": "96Mi"}},
             securityContext={"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                              "capabilities": {"drop": ["ALL"]}})
    spec = dict(automountServiceAccountToken=vault, serviceAccountName=account, containers=[c],
                securityContext={"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
                                 "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}})
    if vault:
        c.update(name="vault", image=VAULT, imagePullPolicy="IfNotPresent", command=["/bin/vault"],
                 args=["server", "-config=/config/vault.hcl"],
                 env=[{"name": "HOME", "value": "/tmp"}],
                 readinessProbe={"tcpSocket": {"port": 8200}, "periodSeconds": 2},
                 volumeMounts=[{"name": "config", "mountPath": "/config", "readOnly": True},
                               {"name": "tls", "mountPath": "/tls", "readOnly": True},
                               {"name": "tmp", "mountPath": "/tmp"}])
        c["resources"]["limits"] = {"cpu": "1", "memory": "512Mi"}
        spec["volumes"] = [{"name": "config", "configMap": {"name": "vault-server"}},
                           {"name": "tls", "secret": {"secretName": "vault-tls", "defaultMode": 288}},
                           {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "32Mi"}}]
    elif name == "parcel-api":
        c.update(args=["api"], readinessProbe={"httpGet": {"path": "/readyz", "port": 8080},
                 "periodSeconds": 2, "failureThreshold": 2},
                 volumeMounts=[{"name": "identity", "mountPath": "/identity", "readOnly": True}])
        spec["volumes"] = [{"name": "identity", "projected": {"defaultMode": 288, "sources": [
            {"serviceAccountToken": {"path": "jwt", "audience": "vault", "expirationSeconds": 600}},
            {"configMap": {"name": "vault-ca", "items": [{"key": "ca.crt", "path": "ca.crt"}]}}]}}]
    else:
        labels = {"app": "client", "access": "approved" if name == "partner" else "unapproved"}
        c["args"] = ["client"]
    result = resource("Pod", name, "vault-lab" if vault else "parcel", spec=spec)
    result["metadata"]["labels"] = labels
    return result


def fixtures(image):
    base = pod("partner", image)
    data = {}
    for case in ("valid", "writable", "automatic-token", "wrong-image", "writable-init", "psa"):
        test = deepcopy(base)
        test["metadata"]["name"] = "check-" + case
        spec = test["spec"]
        c = spec["containers"][0]
        if case == "writable":
            c["securityContext"]["readOnlyRootFilesystem"] = False
        elif case == "automatic-token":
            spec["automountServiceAccountToken"] = True
        elif case == "wrong-image":
            c["image"] = "parcel.local/api:latest"
        elif case == "writable-init":
            init = deepcopy(c)
            init["name"] = "prepare"
            init["securityContext"]["readOnlyRootFilesystem"] = False
            spec["initContainers"] = [init]
        elif case == "psa":
            c["securityContext"]["allowPrivilegeEscalation"] = True
        data[case] = test
    return data
