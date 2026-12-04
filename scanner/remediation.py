import yaml
import copy


REMEDIATION_RULES = {
    "KSV-0017": {
        "field": "securityContext.privileged",
        "proposed": False,
        "reason": "Reduces elevated host access."
    },
    "KSV-0001": {
        "field": "securityContext.allowPrivilegeEscalation",
        "proposed": False,
        "reason": "Prevents privilege escalation."
    },
    "KSV-0012": {
        "field": "securityContext.runAsNonRoot",
        "proposed": True,
        "reason": "Requires the container to run as a non-root user."
    },
    "KSV-0014": {
        "field": "securityContext.readOnlyRootFilesystem",
        "proposed": True,
        "reason": "Prevents writes to the container root filesystem."
    }
}


def generate_remediation(finding):
    rule = REMEDIATION_RULES.get(finding.get("id"))

    if not rule:
        return None

    return {
        "finding_id": finding["id"],
        "title": finding["title"],
        "field": rule["field"],
        "current": {
            "KSV-0017": True,
            "KSV-0001": True,
            "KSV-0012": 0,
            "KSV-0014": False
        }.get(finding["id"]),
        "proposed": rule["proposed"],
        "reason": rule["reason"],
        "requires_review": True
    }


def apply_remediations(yaml_content, selected_findings, target_container_name):
    document = yaml.safe_load(yaml_content)
    updated = copy.deepcopy(document)

    if not isinstance(updated, dict):
        raise ValueError("Expected a Kubernetes YAML object.")

    spec = updated.get("spec", {})
    template = spec.get("template", {})
    pod_spec = template.get("spec", spec)

    containers = pod_spec.get("containers", [])

    target_found = False

    for container in containers:
        if container.get("name") != target_container_name:
            continue

        target_found = True
        security = container.setdefault("securityContext", {})

        if not isinstance(security, dict):
            raise ValueError("Invalid securityContext configuration.")

        for finding in selected_findings:
            rule = REMEDIATION_RULES.get(finding.get("id"))

            if not rule:
                continue

            field = rule["field"].split(".")[-1]
            security[field] = rule["proposed"]

    if not target_found:
        raise ValueError(
            f"Container '{target_container_name}' was not found."
        )

    return yaml.safe_dump(updated, sort_keys=False)