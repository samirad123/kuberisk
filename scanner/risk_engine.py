SEVERITY_SCORES = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 2,
    "UNKNOWN": 1
}


def calculate_risk(finding):
    severity = finding.get("severity", "UNKNOWN").upper()
    score = SEVERITY_SCORES.get(severity, 1)

    title = finding.get("title", "").lower()

    if "privileged" in title:
        score += 3

    if "runs as root" in title:
        score += 2

    if "root file system is not read-only" in title:
        score += 1

    return min(score, 10)


def prioritize_findings(findings):
    for finding in findings:
        finding["risk_score"] = calculate_risk(finding)

    return sorted(
        findings,
        key=lambda x: x["risk_score"],
        reverse=True
    )


if __name__ == "__main__":
    from parser import parse_trivy_report

    findings = parse_trivy_report("data/trivy-report.json")
    prioritized = prioritize_findings(findings)

    print("\nKUBERISK PRIORITIZED FINDINGS")

    for finding in prioritized:
        print(
            f"\nScore: {finding['risk_score']}/10"
            f"\nSeverity: {finding['severity']}"
            f"\nIssue: {finding['title']}"
        )
