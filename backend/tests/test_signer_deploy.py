"""The response-command signer's deployment files (Phase 3e-4): nothing here is applied, so these tests check what would otherwise only fail on a cluster or at `docker compose up`.
Parse the manifests, compare them with the code that reads the environment, and with each other."""
import os
import re

import pytest
import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
P = lambda *a: os.path.join(ROOT, *a)  # noqa: E731
read = lambda *a: open(P(*a)).read()  # noqa: E731
SIGNER_APP = read("backend", "services", "signer", "signer_app.py")
SIGNER_CORE = read("backend", "services", "signer", "signer_core.py")


def docs(*a):
    return [d for d in yaml.safe_load_all(read(*a)) if d]


def kinds():
    d = docs("k8s", "kavach", "13-signer.yaml")
    return {x["kind"]: x for x in d}


def container():
    return kinds()["Deployment"]["spec"]["template"]["spec"]["containers"][0]


def env_names(c):
    return {e["name"] for e in c.get("env", [])}


# ------------------------------------------------------------------ the manifest
def test_the_manifest_has_the_four_objects_and_one_replica_that_recreates():
    k = kinds()
    assert set(k) == {"ConfigMap", "PersistentVolumeClaim", "Service", "Deployment"}
    d = k["Deployment"]["spec"]
    assert d["replicas"] == 1 and d["strategy"]["type"] == "Recreate", "the ledger is one SQLite file: never two pods, never two at once"
    assert k["Service"]["spec"]["type"] == "ClusterIP" and k["Service"]["spec"]["ports"][0]["port"] == 8095


def test_dispatch_is_off_by_default_and_the_ledger_is_on_a_persistent_volume_not_emptydir():
    k = kinds()
    assert k["ConfigMap"]["data"]["RESPONSE_DISPATCH_ENABLED"] == "false"
    vols = {v["name"]: v for v in k["Deployment"]["spec"]["template"]["spec"]["volumes"]}
    assert vols["ledger"]["persistentVolumeClaim"]["claimName"] == k["PersistentVolumeClaim"]["metadata"]["name"] and "emptyDir" not in vols["ledger"]
    mounts = {m["name"]: m for m in container()["volumeMounts"]}
    assert mounts["ledger"]["mountPath"] == os.path.dirname(k["ConfigMap"]["data"]["SIGNER_LEDGER"])
    assert mounts["key"]["readOnly"] is True and mounts["key"]["mountPath"] == os.path.dirname(k["ConfigMap"]["data"]["SIGNER_KEY_FILE"])


def test_the_pod_is_locked_down_and_the_key_is_a_secret_mounted_group_readable_only():
    spec = kinds()["Deployment"]["spec"]["template"]["spec"]
    c = container()
    assert spec["automountServiceAccountToken"] is False and spec["securityContext"]["runAsNonRoot"] is True and spec["securityContext"]["fsGroup"] == spec["securityContext"]["runAsGroup"]
    assert c["securityContext"] == {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
    key = next(v for v in spec["volumes"] if v["name"] == "key")["secret"]
    assert key["secretName"] == "signer-key" and key["defaultMode"] == 0o440, "the signer refuses a key file that others can access (0440 is group-read for fsGroup)"
    assert c["resources"]["limits"]["memory"] and c["startupProbe"]["httpGet"]["path"] == "/healthz"


def test_every_setting_the_signer_reads_is_supplied_and_nothing_unknown_is_passed():
    k = kinds()
    supplied = set(k["ConfigMap"]["data"]) | env_names(container())
    read_by_app = set(re.findall(r'environ(?:\.get)?[\[(]"([A-Z_]+)"', SIGNER_APP)) | set(re.findall(r'environ\[\"([A-Z_]+)\"\]', SIGNER_APP))
    assert read_by_app and read_by_app <= supplied | {"SIGNER_PORT"}, read_by_app - supplied
    unknown = {n for n in supplied if n.startswith(("SIGNER_", "CH_SIGNER", "RESPONSE_"))} - read_by_app
    assert not unknown, unknown
    assert re.search(r"RESPONSE_DISPATCH_ENABLED", SIGNER_APP)


def test_secrets_come_from_secrets_and_a_missing_one_fails_loudly():
    c = container()
    by = {e["name"]: e for e in c["env"]}
    for name in ("CH_SIGNER_PASSWORD", "SIGNER_TOKEN", "SIGNER_INGEST_TOKEN"):
        ref = by[name]["valueFrom"]["secretKeyRef"]
        assert ref["name"] == "siem-signer" and not ref.get("optional"), name
    assert by["SIGNER_INGEST_TOKEN"]["valueFrom"]["secretKeyRef"]["key"] == "INGEST_SIGNER_TOKEN"
    assert by["CH_SIGNER_USER"]["value"] == "siem_signer"
    assert not re.search(r"(password|token)\s*[:=]\s*['\"]?[A-Za-z0-9]{12,}", read("k8s", "kavach", "13-signer.yaml"), re.I), "no secret value in the manifest"


# ------------------------------------------------------------------ the other services that talk to it
def test_ingest_and_the_api_are_given_the_matching_optional_settings():
    idep = next(d for d in yaml.safe_load_all(read("k8s", "kavach", "03-ingest.yaml")) if d and d["kind"] == "Deployment")
    ienv = {e["name"]: e for e in idep["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert ienv["INGEST_SIGNER_TOKEN"]["valueFrom"]["secretKeyRef"] == {"name": "siem-signer", "key": "INGEST_SIGNER_TOKEN", "optional": True}, "ingest must work without the signer secret"
    api = yaml.safe_load_all(read("k8s", "kavach", "07-api.yaml"))
    dep = next(d for d in api if d and d["kind"] == "Deployment")
    env = {e["name"]: e for e in dep["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["SIGNER_URL"]["value"] == "http://signer:8095"
    assert env["SIGNER_TOKEN"]["valueFrom"]["secretKeyRef"] == {"name": "siem-signer", "key": "SIGNER_TOKEN", "optional": True}
    assert env["RESPONSE_DISPATCH_ENABLED"]["valueFrom"]["configMapKeyRef"]["optional"] is True
    cfg = next(d for d in yaml.safe_load_all(read("k8s", "kavach", "01-config.yaml")) if d)["data"]
    assert cfg["RESPONSE_DISPATCH_ENABLED"] == "false", "the API's switch is off by default too"


def test_the_api_and_ingest_read_the_variables_the_manifests_set():
    api_src = read("backend", "api", "src", "respcmd.js")
    for v in ("SIGNER_URL", "SIGNER_TOKEN", "RESPONSE_DISPATCH_ENABLED", "INGEST_ADMIN_URL", "INGEST_ADMIN_TOKEN"):
        assert v in api_src, v
    assert "INGEST_SIGNER_TOKEN" in read("backend", "services", "ingest", "app.py")


def test_the_network_policy_lets_only_the_api_reach_the_signer_and_the_signer_reach_only_what_it_needs():
    pol = {d["metadata"]["name"]: d for d in docs("k8s", "kavach", "optional", "networkpolicies.yaml")}
    s = pol["signer"]["spec"]
    assert s["podSelector"]["matchLabels"] == {"app": "signer"} and s["policyTypes"] == ["Ingress", "Egress"]
    assert s["ingress"] == [{"from": [{"podSelector": {"matchLabels": {"app": "api"}}}], "ports": [{"port": 8095}]}]
    targets = []
    for e in s["egress"]:
        for t in e["to"]:
            targets.append(t.get("podSelector", {}).get("matchLabels", {}).get("app") or t.get("podSelector", {}).get("matchLabels", {}).get("k8s-app") or ("clickhouse" if "ipBlock" in t else "?"))
    assert sorted(targets) == ["clickhouse", "ingest", "kube-dns"], targets
    assert {"port": 8483} in next(e for e in s["egress"] if e["to"][0].get("podSelector", {}).get("matchLabels") == {"app": "ingest"})["ports"]
    api_to = [t["podSelector"]["matchLabels"]["app"] for e in pol["api"]["spec"]["egress"] for t in e["to"] if "podSelector" in t and "app" in t["podSelector"].get("matchLabels", {})]
    assert "signer" in api_to
    ing_from = [t["podSelector"]["matchLabels"]["app"] for e in pol["ingest"]["spec"]["ingress"] for t in e.get("from", []) if "podSelector" in t]
    assert sorted(ing_from) == ["api", "signer"]
    others = [n for n, d in pol.items() if n not in ("signer", "api", "default-deny") and any(t.get("podSelector", {}).get("matchLabels") == {"app": "signer"} for e in d["spec"].get("egress", []) for t in e.get("to", []))]
    assert not others, "nothing but the api may call the signer: " + str(others)


def test_the_signer_never_gets_the_admin_token_of_ingest():
    """its own, narrower token opens one question; the admin token would open everything"""
    assert "INGEST_ADMIN_TOKEN" not in read("k8s", "kavach", "13-signer.yaml") and "INGEST_ADMIN_TOKEN" not in SIGNER_APP
    assert "INGEST_ADMIN_TOKEN" not in read("docker-compose.yml").split("  signer:")[1].split("\n  writer:")[0]


# ------------------------------------------------------------------ images, compose, scripts
def test_both_dockerfiles_install_the_pinned_requirements_and_run_as_a_non_root_user():
    req = read("backend", "services", "signer", "requirements.txt")
    assert re.search(r"^cryptography==\d", req, re.M) and re.search(r"^requests==\d", req, re.M)
    assert read("backend", "dev-files", "signer-requirements.txt") == req, "the production build context reads its own copy: keep them identical"
    for f, copy in (("backend/services/signer/Dockerfile", "COPY backend/services/signer /srv/signer"), ("backend/Dockerfile.signer", "services/signer /srv/signer")):
        t = read(*f.split("/"))
        assert copy in t and "services/common" in t and re.search(r"USER (siem|sentinel)", t) and "EXPOSE 8095" in t and "signer_app.py" in t, f
    prod = read("backend", "Dockerfile.signer")
    assert "kavach-signer" in prod and "--mount=type=secret,id=gitkey" in prod and "signer-requirements.txt" in prod


def test_the_signing_library_is_in_no_other_image():
    for f in (("backend", "services", "requirements.txt"), ("backend", "dev-files", "requirements.txt")):
        assert "cryptography" not in read(*f), "the signing library belongs to the signer's image only: " + "/".join(f)
    for f in ("Dockerfile", "Dockerfile.ai", "Dockerfile.api"):
        assert "services/signer" not in read("backend", f), f


def test_compose_has_an_opt_in_signer_profile_with_a_locked_down_container_and_a_persistent_ledger():
    c = yaml.safe_load(read("docker-compose.yml"))
    s = c["services"]["signer"]
    assert s["profiles"] == ["signer"] and s["read_only"] is True and s["cap_drop"] == ["ALL"] and "no-new-privileges:true" in s["security_opt"]
    assert any(v.startswith("signer-data:") for v in s["volumes"]) and "signer-data" in c["volumes"]
    assert any(v.endswith("/run/secrets/signer.key:ro") for v in s["volumes"])
    assert s["environment"]["RESPONSE_DISPATCH_ENABLED"].endswith(":-false}"), "off by default"
    assert c["services"]["api"]["environment"]["RESPONSE_DISPATCH_ENABLED"].endswith(":-false}")
    assert "SIGNER_TOKEN" in c["services"]["api"]["environment"] and "INGEST_SIGNER_TOKEN" in c["services"]["ingest"]["environment"]
    assert "CH_SIGNER_PASSWORD" in c["services"]["migrate"]["environment"]


def test_nothing_in_compose_fails_when_the_signer_is_not_wanted():
    """compose evaluates ${VAR:?msg} for the WHOLE file, even for a profile that is not started: a required variable here would break `docker compose up` for everyone"""
    text = read("docker-compose.yml")
    assert not re.findall(r"\$\{[A-Z_]*SIGNER[A-Z_]*:\?", text)


def test_the_env_example_and_init_script_generate_the_new_secrets():
    ex, init = read(".env.example"), read("scripts", "init-env.sh")
    for k in ("CH_SIGNER_PASSWORD", "SIGNER_TOKEN", "INGEST_SIGNER_TOKEN"):
        assert re.search(r"^%s=GENERATE" % k, ex, re.M), k
    assert re.search(r"^RESPONSE_DISPATCH_ENABLED=false", ex, re.M)
    assert "CH_SIGNER_PASSWORD" in re.search(r'SHORT="([^"]*)"', init).group(1)
    long_ = re.search(r'LONG="([^"]*)"', init).group(1).split()
    assert "SIGNER_TOKEN" in long_ and "INGEST_SIGNER_TOKEN" in long_, "the signer refuses tokens under 32 characters: they must be generated long"


def test_deploy_script_deploys_the_signer_only_when_asked_and_only_with_its_secrets():
    d = read("k8s", "kavach", "deploy.sh")
    block = d[d.index('if [ "${WITH_SIGNER:-}" = 1 ]'):d.index('if [ "${1:-}" = "--no-ollama" ]')]
    assert "get secret siem-signer signer-key" in block and "exit 1" in block and "apply 13-signer.yaml" in block and "skipped signer" in block
    assert "13-signer.yaml" not in d.replace(block, "")


def test_the_readme_gives_the_steps_in_a_safe_order_including_the_kafka_topic():
    r = read("k8s", "kavach", "README.md")
    sec = r[r.index("## Response channel"):r.index("## Things to know")]
    assert "siem-raw-endpoint" in sec and sec.index("Kafka topic") < sec.index("ClickHouse") < sec.index("Signing key") < sec.index("Images") < sec.index("Switch on")
    assert "delete the local file" in sec and "encryption at rest" in sec and "RESPONSE_DISPATCH_ENABLED" in sec


def test_the_migration_tool_creates_the_signer_user_with_the_same_name_the_deployment_uses():
    mig = read("backend", "services", "common", "siemcommon", "migrate.py")
    assert '"siem_signer", "CH_SIGNER_PASSWORD"' in mig
    assert "GRANT SELECT ON siem.response_actions TO siem_signer" in mig
