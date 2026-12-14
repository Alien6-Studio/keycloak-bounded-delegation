"""Check the extension's SDK, test, wrapper and workflow contracts for drift."""
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

import yaml
import lifecycle
import release as release_tools

ROOT = Path(__file__).resolve().parents[1]


def check_window(contract):
    versions = contract["keycloak"]
    if (contract["schema"] != 1 or contract["java"] != 21 or contract["state"] != "experimental"
            or not versions or len(versions) != len(set(versions))
            or any(not re.fullmatch(r"\d+\.\d+\.\d+", version, re.ASCII) for version in versions)):
        raise ValueError("Invalid experimental qualification window")
    return versions


def check_sdk_defaults(root, contract, versions):
    pom = ET.parse(root / "pom.xml").getroot()
    policy = contract.get("release", {})
    if policy != {"stable_version": "0.1.1", "support_policy": "SECURITY.md"}:
        raise ValueError("Stable release requires its exact reviewed support policy")
    default = pom.findtext("{*}properties/{*}keycloak.version")
    if default not in versions:
        raise ValueError("Default Maven SDK is not qualified")
    release_tools.release_version(pom.findtext("{*}version"), contract, root)
    task_source = (root / "src/main/java/io/alien6/keycloak/delegation/TaskContext.java").read_text()
    task_sdks = re.search(r'Set.of\(([^)]*)\).contains\(Version.VERSION\)', task_source)
    if task_sdks is None or sorted(re.findall(r'"([0-9.]+)"', task_sdks[1])) != sorted(versions):
        raise ValueError("Task capability SDK window differs from native qualification")
    make_default = re.search(r"(?m)^KEYCLOAK_VERSION \?= (\S+)$", (root / "Makefile").read_text())
    if make_default is None or make_default[1] != default:
        raise ValueError("Make and Maven must use the same qualified default SDK")
    if pom.findtext("{*}properties/{*}maven.compiler.release") != str(contract["java"]):
        raise ValueError("Java release differs from qualification")


def check_native_tests(root, contract):
    test = root / "src/it/java" / (contract["native"]["test_class"].replace(".", "/") + ".java")
    names = sorted(re.findall(r"@Test\s+void\s+(\w+)\(", test.read_text()))
    if not names or names != contract["native"]["tests"] or len(names) != len(set(names)):
        raise ValueError("Native test inventory drift")


def check_cluster_images(images, versions):
    return (images.get("schema") == 1 and set(images.get("keycloak", {})) == set(versions)
            and all(re.fullmatch(r"quay\.io/keycloak/keycloak:" + re.escape(version) + r"@sha256:[0-9a-f]{64}", image)
                    for version, image in images["keycloak"].items())
            and re.fullmatch(r"docker\.io/library/postgres:[0-9.]+@sha256:[0-9a-f]{64}", images.get("postgres", "")))


def check_cluster(root, contract, versions):
    cluster = contract["cluster"]
    cluster_source = root / "src/cluster/java" / (cluster["test_class"].replace(".", "/") + ".java")
    cluster_tests = sorted(re.findall(r"@Test\s+@Order\(\d+\)\s+void\s+(\w+)\(", cluster_source.read_text()))
    images = json.loads((root / cluster["images"]).read_text())
    if (cluster.get("required_for_release") is not True or cluster.get("state_store") != "database" or cluster.get("feature") != "stateless"
            or not cluster_tests or cluster_tests != cluster["tests"] or len(cluster_tests) != len(set(cluster_tests))
            or not check_cluster_images(images, versions)):
        raise ValueError("Native database/cluster qualification inventory drift")


def check_lifecycle_baseline(baseline, versions):
    return (baseline.get("schema") == 1 and baseline.get("repository") == "Alien6-Studio/keycloak-bounded-delegation"
            and re.fullmatch(r"[0-9a-f]{40}", baseline.get("revision", ""))
            and baseline.get("tag") == "v0.1.0"
            and baseline.get("published_jars") and isinstance(baseline.get("source_built"), list)
            and len(set(baseline["published_jars"])) + len(baseline["source_built"]) == len(versions)
            and set(baseline["published_jars"]) | set(baseline["source_built"]) == set(versions)
            and all(re.fullmatch(r"[0-9a-f]{64}", value) for value in baseline["published_jars"].values()))


def check_lifecycle(root, contract, versions):
    lifetime = contract["lifecycle"]
    baseline = json.loads((root / lifetime["baseline"]).read_text())
    if (lifetime.get("required_for_release") is not True or lifetime.get("checks") != list(lifecycle.CHECKS)
            or not check_lifecycle_baseline(baseline, versions)):
        raise ValueError("Native lifecycle qualification inventory drift")


def check_workflows(root, contract, versions):
    for filename in ("ci.yml", "release.yml"):
        workflow = yaml.safe_load((root / ".github/workflows" / filename).read_text())
        if workflow["jobs"]["qualify"]["strategy"]["matrix"]["keycloak"] != versions:
            raise ValueError("SDK matrix drift in " + filename)
    consumer_versions = contract["integrations"]["hanko"]["keycloak"]
    consumer_workflow = yaml.safe_load((root / ".github/workflows/consumer-interop.yml").read_text())
    if (not consumer_versions or len(set(consumer_versions)) != len(consumer_versions)
            or not set(consumer_versions) <= set(versions)
            or consumer_workflow["jobs"]["hanko"]["strategy"]["matrix"]["keycloak"] != consumer_versions):
        raise ValueError("Consumer SDK matrix differs from its own pinned fixtures")
    environment = json.loads((root / ".github/release-environment.json").read_text())
    release = yaml.safe_load((root / ".github/workflows/release.yml").read_text())
    if (environment != {"name": "release", "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
                        "allowed_refs": [{"name": "main", "type": "branch"}], "required_reviewers": []}
            or release["jobs"]["draft"]["environment"] != environment["name"]
            or release["jobs"]["eligibility"]["steps"][0]["with"]["ref"] != "${{ github.workflow_sha }}"
            or release["jobs"]["draft"]["permissions"] != {"contents": "write", "id-token": "write", "attestations": "write"}):
        raise ValueError("Release environment/publisher authority drift")


def check_pins(root):
    lines = (root / ".mvn/wrapper/maven-wrapper.properties").read_text().splitlines()
    properties = {key: value for key, separator, value in (line.partition("=") for line in lines) if separator}
    if (not re.fullmatch(r"https://repo\.maven\.apache\.org/maven2/org/apache/maven/apache-maven/([0-9.]+)/apache-maven-\1-bin\.zip", properties.get("distributionUrl", ""))
            or not re.fullmatch(r"[0-9a-f]{64}", properties.get("distributionSha256Sum", ""))):
        raise ValueError("Maven wrapper must pin its official distribution and SHA256")
    for path in (root / ".github/workflows").glob("*.yml"):
        for action in re.findall(r"uses:\s*([^\s#]+)", path.read_text()):
            if not re.fullmatch(r"[A-Za-z0-9_./-]+@[0-9a-f]{40}", action):
                raise ValueError("Action must use an immutable SHA: " + action)
    upstream = json.loads((root / "upstream.json").read_text())
    if upstream["repository"] != "keycloak/keycloak" or not re.fullmatch(r"[0-9a-f]{40}", upstream["revision"]):
        raise ValueError("Upstream source review needs an immutable official revision")


def check(root=ROOT):
    contract = json.loads((root / "compatibility.json").read_text())
    versions = check_window(contract)
    check_sdk_defaults(root, contract, versions)
    check_native_tests(root, contract)
    check_cluster(root, contract, versions)
    check_lifecycle(root, contract, versions)
    check_workflows(root, contract, versions)
    check_pins(root)


if __name__ == "__main__":
    try:
        check()
        print("SDK, native tests, wrapper and workflow contracts match")
    except (ValueError, KeyError, OSError, ET.ParseError, yaml.YAMLError) as error:
        print("Project contract failed: " + str(error), file=sys.stderr)
        raise SystemExit(1) from error
