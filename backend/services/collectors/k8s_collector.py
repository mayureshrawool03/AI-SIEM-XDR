"""Kubernetes inventory + RBAC collector (read-only API calls). Audit events arrive separately via the audit webhook
(POST /v1/k8s/audit/<cluster>, see docs/kubernetes.md).

NOT exercised against a live cluster in this repository's CI (no cluster available): treat as beta.
Needs a ServiceAccount with get/list on pods, deployments, daemonsets, statefulsets, (cluster)roles, (cluster)rolebindings."""
import os
import re
import time

import requests

from base import Client
from siemcommon.config import env

API = env("K8S_API_URL", "https://%s:%s" % (env("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc"), env("KUBERNETES_SERVICE_PORT", "443")))
TOKEN_FILE = env("K8S_TOKEN_FILE", "/var/run/secrets/kubernetes.io/serviceaccount/token")
K8S_CA = env("K8S_CA_FILE", "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
CLUSTER = env("K8S_CLUSTER_NAME", "default")


def kget(path):
    out, tok = [], open(TOKEN_FILE).read().strip()
    cont = ""
    while True:
        r = requests.get(API + path, headers={"Authorization": "Bearer " + tok}, verify=K8S_CA, timeout=30,
                         params={"limit": 500, "continue": cont} if cont else {"limit": 500})
        r.raise_for_status()
        j = r.json()
        out += j.get("items", [])
        cont = j.get("metadata", {}).get("continue", "")
        if not cont:
            return out


# Extra, read-only detail for the workload view (docs/kubernetes.md). Everything here is bounded, and nothing that commonly holds a secret is collected:
# environment variables, volume contents, ConfigMap/Secret data and the kubectl last-applied annotation are never read into an event.
MAX_CONTAINERS = 20
MAX_ANNOTATIONS = 30
SKIP_ANNOTATIONS = {"kubectl.kubernetes.io/last-applied-configuration"}
SENSITIVE_KEY = re.compile(r"(secret|token|passw|credential|api-?key|private)", re.I)


def safe_annotations(ann):
    """Annotation keys with short values. A key that looks credential-related keeps its key but never its value."""
    out = {}
    for k, v in sorted((ann or {}).items())[:MAX_ANNOTATIONS]:
        if k in SKIP_ANNOTATIONS:
            continue
        out[str(k)[:100]] = "[not collected]" if SENSITIVE_KEY.search(str(k)) else str(v)[:120]
    return out


def container_facts(c, init, image_ids):
    sc = c.get("securityContext") or {}
    caps = sc.get("capabilities") or {}
    return {"name": str(c.get("name", ""))[:63], "init": bool(init), "image": str(c.get("image", ""))[:300],
            "image_id": str(image_ids.get(c.get("name"), ""))[:300],
            "privileged": bool(sc.get("privileged")), "run_as_non_root": sc.get("runAsNonRoot"), "run_as_user": sc.get("runAsUser"),
            "allow_privilege_escalation": sc.get("allowPrivilegeEscalation"), "read_only_root_fs": sc.get("readOnlyRootFilesystem"),
            "capabilities_add": [str(x)[:32] for x in (caps.get("add") or [])[:20]], "capabilities_drop": [str(x)[:32] for x in (caps.get("drop") or [])[:20]],
            "has_limits": bool((c.get("resources") or {}).get("limits"))}


def podspec_facts(spec, image_ids=None):
    cs = spec.get("containers", []) + spec.get("initContainers", [])
    sc = lambda c: c.get("securityContext") or {}
    psc = spec.get("securityContext") or {}
    ids = image_ids or {}
    n_main = len(spec.get("containers", []))
    return {"images": [c.get("image", "") for c in cs],
            "privileged": any(sc(c).get("privileged") for c in cs),
            "host_network": bool(spec.get("hostNetwork")), "host_pid": bool(spec.get("hostPID")),
            "host_path": any("hostPath" in v for v in spec.get("volumes", [])),
            "run_as_root": not (psc.get("runAsNonRoot") or all(sc(c).get("runAsNonRoot") for c in cs)),
            "has_limits": all((c.get("resources") or {}).get("limits") for c in cs),
            "service_account": spec.get("serviceAccountName", "default"), "node": spec.get("nodeName", ""),
            "containers": [container_facts(c, i >= n_main, ids) for i, c in enumerate(cs[:MAX_CONTAINERS])],
            "pod_security_context": {"run_as_non_root": psc.get("runAsNonRoot"), "run_as_user": psc.get("runAsUser"),
                                     "seccomp_profile": (psc.get("seccompProfile") or {}).get("type")}}


def status_image_ids(status):
    """container name -> imageID (the digest the node actually pulled), from a Pod's status. Workload templates have none."""
    out = {}
    for st in (status.get("containerStatuses") or []) + (status.get("initContainerStatuses") or []):
        if st.get("name") and st.get("imageID"):
            out[st["name"]] = st["imageID"]
    return out


def ready_count(kind, status):
    key = {"Deployment": "readyReplicas", "StatefulSet": "readyReplicas", "DaemonSet": "numberReady"}.get(kind)
    return int(status.get(key) or 0) if key else None


def main():
    cl = Client("k8s-collector", "1.0.0", "COLLECTOR_ENROLL_TOKEN", "/data/identity.json", "k8s:")
    asset = "k8s:" + CLUSTER
    interval = int(env("COLLECTOR_INTERVAL_S", "600"))
    while True:
        evs = []
        try:
            for kind, path, tmpl in (("Pod", "/api/v1/pods", "pod"), ("Deployment", "/apis/apps/v1/deployments", "tmpl"),
                                     ("DaemonSet", "/apis/apps/v1/daemonsets", "tmpl"), ("StatefulSet", "/apis/apps/v1/statefulsets", "tmpl")):
                for it in kget(path):
                    spec = it["spec"] if tmpl == "pod" else it["spec"]["template"]["spec"]
                    p = {"cluster": CLUSTER, "namespace": it["metadata"].get("namespace", ""), "kind": kind, "name": it["metadata"]["name"],
                         "uid": it["metadata"].get("uid", ""), "labels": it["metadata"].get("labels", {}),
                         "replicas": (it.get("spec") or {}).get("replicas", 1) if kind != "Pod" else 1}
                    status = it.get("status") or {}
                    p.update(podspec_facts(spec, status_image_ids(status) if tmpl == "pod" else None))
                    p["annotations"] = safe_annotations(it["metadata"].get("annotations"))
                    rc = ready_count(kind, status)
                    if rc is not None:
                        p["ready_replicas"] = rc
                    if tmpl == "pod":
                        p["phase"] = str(status.get("phase", ""))[:32]
                    evs.append(cl.event("k8s.inventory", asset, CLUSTER, p, "k8s_cluster", "kube-apiserver"))
            roles = {("ClusterRole", "", r["metadata"]["name"]): r.get("rules", []) for r in kget("/apis/rbac.authorization.k8s.io/v1/clusterroles")}
            for r in kget("/apis/rbac.authorization.k8s.io/v1/roles"):
                roles[("Role", r["metadata"]["namespace"], r["metadata"]["name"])] = r.get("rules", [])
            for kind, path in (("ClusterRoleBinding", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"),
                               ("RoleBinding", "/apis/rbac.authorization.k8s.io/v1/rolebindings")):
                for b in kget(path):
                    ref = b["roleRef"]
                    ns = b["metadata"].get("namespace", "")
                    rules = roles.get((ref["kind"], "" if ref["kind"] == "ClusterRole" else ns, ref["name"]), [])
                    evs.append(cl.event("k8s.rbac", asset, CLUSTER, {
                        "cluster": CLUSTER, "kind": kind, "namespace": ns, "name": b["metadata"]["name"], "role_ref": ref["name"],
                        "subjects": [{"kind": s.get("kind"), "name": s.get("name"), "namespace": s.get("namespace", "")} for s in b.get("subjects", [])],
                        "rules": [{"verbs": r.get("verbs", []), "resources": r.get("resources", []), "apiGroups": r.get("apiGroups", [])} for r in rules][:50]},
                        "k8s_cluster", "kube-apiserver"))
            cl.send(evs)
            cl.log.info("sent %d inventory events", len(evs))
        except Exception as e:
            cl.log.error("collection failed: %s", e)
        time.sleep(interval)


if __name__ == "__main__":
    main()
