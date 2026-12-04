import json
from pathlib import Path


def parse_trivy_report(report_path):
    with open(report_path, "r") as file:
        report = json.load(file)

    findings = []

    for result in report.get("Results", []):
        for item in result.get("Misconfigurations", []):

            cause = item.get("CauseMetadata", {})
            code = cause.get("Code", {})
            code_lines = code.get("Lines", [])

            source_lines = [
                {
                    "number": line.get("Number"),
                    "content": line.get("Content", ""),
                    "is_cause": line.get("IsCause", False)
                }
                for line in code_lines
            ]

            findings.append({
                "id": item.get("ID", "N/A"),
                "title": item.get("Title", "Unknown"),
                "severity": item.get("Severity", "UNKNOWN"),
                "description": item.get("Description", ""),
                "message": item.get("Message", ""),
                "resolution": item.get("Resolution", ""),
                "resource": result.get("Target", ""),
                "start_line": cause.get("StartLine"),
                "end_line": cause.get("EndLine"),
                "source_lines": source_lines,
                "status": item.get("Status", ""),
                "reference": item.get("PrimaryURL", "")
            })

    return findings


if __name__ == "__main__":
    path = Path("data/trivy-report.json")
    findings = parse_trivy_report(path)

    print(f"\nTotal findings: {len(findings)}")

    for finding in findings:
        print(
            f"\n[{finding['severity']}] {finding['id']}"
            f"\nTitle: {finding['title']}"
            f"\nResource: {finding['resource']}"
            f"\nLines: {finding['start_line']}-{finding['end_line']}"
            f"\nVulnerable code:"
        )

        for line in finding["source_lines"]:
            marker = " <-- ISSUE" if line["is_cause"] else ""
            print(f"{line['number']}: {line['content']}{marker}")

        print(f"Fix: {finding['resolution']}")
