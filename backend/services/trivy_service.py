import json
import subprocess
import tempfile
from pathlib import Path

from scanner.parser import parse_trivy_report
from scanner.risk_engine import prioritize_findings


TRIVY_PATH = "/opt/homebrew/bin/trivy"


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
