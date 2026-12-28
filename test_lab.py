import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import checks
from workload import fixtures, pod, service


class SecurityTests(unittest.TestCase):
    def test_workloads(self):
        for name in ("parcel-api", "vault", "visitor", "partner"):
            spec = pod(name, checks.SAMPLE)["spec"]
            self.assertEqual(spec["automountServiceAccountToken"], name == "vault")
            self.assertEqual(spec["securityContext"]["seccompProfile"]["type"], "RuntimeDefault")
            self.assertTrue(spec["securityContext"]["runAsNonRoot"])
            c = spec["containers"][0]
            sc = c["securityContext"]
            self.assertEqual(sc["capabilities"], {"drop": ["ALL"]})
            self.assertFalse(sc["allowPrivilegeEscalation"])
            self.assertTrue(sc["readOnlyRootFilesystem"])
            self.assertTrue("@sha256:" in c["image"] if name == "vault" else c["imagePullPolicy"] == "Never")

    def test_projected_identity(self):
        spec = pod("parcel-api", checks.SAMPLE)["spec"]
        projected = spec["volumes"][0]["projected"]
        identity = projected["sources"][0]["serviceAccountToken"]
        self.assertEqual(identity["audience"], "vault")
        self.assertEqual(identity["expirationSeconds"], 600)
        self.assertNotIn("env", spec["containers"][0])

    def test_no_silent_tag_fallback(self):
        with self.assertRaises(ValueError):
            pod("parcel-api", "parcel.local/api:latest")

    def test_selectors(self):
        for name, ns, port in (("vault", "vault-lab", 8200), ("parcel-api", "parcel", 8080)):
            svc = service(name, ns, port)
            self.assertEqual(svc["spec"]["selector"], pod(name, checks.SAMPLE)["metadata"]["labels"])
            self.assertNotIn("externalIPs", svc["spec"])

    def test_fixtures_independent(self):
        samples = fixtures(checks.SAMPLE)
        self.assertEqual(set(samples), {"valid", *checks.MESSAGES})
        self.assertEqual(len(samples["valid"]["spec"]["containers"]), 1)
        self.assertTrue(samples["valid"]["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"])
        self.assertFalse(samples["writable-init"]["spec"]["initContainers"][0]["securityContext"]["readOnlyRootFilesystem"])

    def test_cluster_guard(self):
        with patch.object(Path, "read_text", return_value="other-control-plane"):
            with self.assertRaises(RuntimeError):
                checks.cluster()

    def test_benchmark_counts_and_incomplete_reports(self):
        groups = [{"node_type": target, "tests": [{"results": [{"status": state}]}]}
                  for target, state in [("master", "PASS"), ("node", "FAIL"), ("etcd", "WARN")]]
        counts = checks.benchmark_counts(json.dumps({"Controls": groups}))
        self.assertEqual(counts, {"PASS": 1, "FAIL": 1, "WARN": 1})
        for bad in [groups[:2], [groups[0]] * 3, groups[:2] + [{"node_type": "etcd", "tests": []}]]:
            with self.assertRaises(RuntimeError):
                checks.benchmark_counts(json.dumps({"Controls": bad}))

    def test_audit_preflight(self):
        patch_text = checks.kind_config()["nodes"][0]["kubeadmConfigPatches"][0]
        self.assertIn("kubeadm.k8s.io/v1beta3", patch_text)
        self.assertIn("audit-log-path: /var/log/parcel/audit.log", patch_text)
        flags = ["kube-apiserver", "--audit-policy-file=/etc/parcel/audit.yaml"]
        with patch.object(checks, "cluster", return_value="parcel-0123456789ab"), \
                patch.object(checks, "k") as kube, patch.object(checks, "report"):
            def spec():
                return json.dumps({"spec": {"containers": [{"command": flags}]}})
            kube.return_value.stdout = spec()
            with self.assertRaisesRegex(RuntimeError, "audit flags missing"):
                checks.audit_preflight()
            flags.append("--audit-log-path=/var/log/parcel/audit.log")
            kube.return_value.stdout = spec()
            checks.audit_preflight()

    def test_audit_waits_for_current_requests(self):
        events = [{"auditID": uid, "stage": "ResponseComplete", "level": "Metadata",
                   "responseStatus": {"code": code}, "objectRef": {"resource": kind, "name": name}}
                  for uid, code, kind, name in [("old", 403, "secrets", "sentinel"),
                                                ("allow", 200, "configmaps", "release"),
                                                ("deny", 403, "secrets", "sentinel")]]
        reads = [Mock(returncode=1, stderr="No such file or directory"),
                 Mock(returncode=0, stdout="\n".join(map(json.dumps, events[:2]))),
                 Mock(returncode=0, stdout="\n".join(map(json.dumps, events)))]
        alert = {"rule": "Parcel secret access denied", "output_fields": {"ka.auditid": "deny"}}
        with tempfile.TemporaryDirectory() as d, patch.object(checks, "STATE", Path(d)), \
                patch.object(checks, "run", side_effect=reads), patch.object(checks.time, "sleep"), \
                patch.object(checks, "falco", return_value=[alert]), patch.object(checks, "report"):
            checks.detect("node", {"allow": 200, "deny": 403})
            recorded = (Path(d) / "events.jsonl").read_text().splitlines()
            self.assertEqual([json.loads(row) for row in recorded], events[1:])

    def test_falco_metadata(self):
        checks.BUILD.mkdir(exist_ok=True)
        base = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata",
                "stage": "ResponseComplete", "verb": "get",
                "user": {"username": "system:serviceaccount:parcel:observer"},
                "requestReceivedTimestamp": "2026-12-01T12:37:00.000000Z",
                "stageTimestamp": "2026-12-01T12:37:00.002000Z"}
        items = []
        for i, (resource, code) in enumerate([("secrets", 403), ("secrets", 200), ("configmaps", 200)]):
            items.append({**base, "auditID": f"e07a49e2-d03b-41e9-b248-86b9a92d969{i}",
                          "requestURI": f"/api/v1/namespaces/parcel/{resource}/sentinel",
                          "objectRef": {"resource": resource, "namespace": "parcel", "name": "sentinel"},
                          "responseStatus": {"code": code}})
        with tempfile.TemporaryDirectory() as d:
            events = Path(d) / "metadata.jsonl"
            events.write_text("".join(json.dumps(row) + "\n" for row in items))
            alerts = checks.falco(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["output_fields"]["ka.auditid"], items[0]["auditID"])
