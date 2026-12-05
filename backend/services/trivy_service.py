import json
import subprocess
import tempfile
import os
import shutil
from pathlib import Path

from scanner.parser import parse_trivy_report
from scanner.risk_engine import prioritize_findings


TRIVY_PATH = os.getenv("TRIVY_PATH") or shutil.which("trivy") or "/usr/local/bin/trivy"


def scan_kubernetes_config(yaml_content: bytes):
    with tempfile.TemporaryDirectory() as temp_dir:
        config_path = Path(temp_dir) / "config.yaml"
        report_path = Path(temp_dir) / "report.json"

        config_path.write_bytes(yaml_content)

        command = [
            TRIVY_PATH,
            "config",
            "--format", "json",
            "--output", str(report_path),
            str(config_path),
        ]

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError("Trivy scan timed out.")
        except OSError as error:
            raise RuntimeError(f"Could not start Trivy: {error}")

        if result.returncode != 0:
            raise RuntimeError(
                f"Trivy scan failed: {result.stderr.strip()}"
            )

        if not report_path.exists():
            raise RuntimeError("Trivy did not generate a report.")

        findings = parse_trivy_report(report_path)
        prioritized = prioritize_findings(findings)

        severity_summary = {
        severity: sum(
            1 for finding in prioritized
            if finding["severity"].upper() == severity
    )
        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
}

        return {
        "total_findings": len(prioritized),
        "severity_summary": severity_summary,
        "findings": prioritized,
}

def scan_github_repository(repository_full_name, branch=None):
    """
    Scan all supported Kubernetes YAML files in a GitHub repository.
    Consolidate findings into one repository-level report.
    """

    from backend.services.github_service import (
        list_configuration_files,
        get_configuration_file_content,
    )

    # Discover configuration files
    repository_data = list_configuration_files(
        repository_full_name,
        branch,
    )

    selected_branch = repository_data["branch"]

    kubernetes_files = [
        file
        for file in repository_data["files"]
        if file["type"] == "kubernetes"
    ]

    all_findings = []
    file_results = []
    scan_errors = []

    severity_summary = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0,
    }

    # Fetch and scan every Kubernetes configuration file
    for file in kubernetes_files:
        file_path = file["path"]

        try:
            github_file = get_configuration_file_content(
                repository_full_name,
                file_path,
                selected_branch,
            )

            yaml_content = github_file["content"].encode("utf-8")

            scan_result = scan_kubernetes_config(yaml_content)

            findings = scan_result["findings"]

            # Associate every finding with its original GitHub file
            for finding in findings:
                finding["source_file"] = file_path

            all_findings.extend(findings)

            for severity, count in scan_result["severity_summary"].items():
                severity_summary[severity] += count

            file_results.append({
                "path": file_path,
                "status": "completed",
                "total_findings": scan_result["total_findings"],
            })

        except Exception as error:
            scan_errors.append({
                "path": file_path,
                "error": str(error),
            })

            file_results.append({
                "path": file_path,
                "status": "failed",
                "error": str(error),
            })

    return {
        "repository": repository_full_name,
        "branch": selected_branch,
        "total_files_found": len(kubernetes_files),
        "total_files_scanned": sum(
            1 for result in file_results
            if result["status"] == "completed"
        ),
        "total_findings": len(all_findings),
        "severity_summary": severity_summary,
        "findings": all_findings,
        "file_results": file_results,
        "scan_errors": scan_errors,
    }
