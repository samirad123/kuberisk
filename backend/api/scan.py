
from fastapi import APIRouter, UploadFile, File, HTTPException, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session
import yaml
import re
from backend.services.github_service import list_installation_repositories
from backend.services.trivy_service import (
    scan_kubernetes_config,
    scan_github_repository,
)

from backend.core.database import get_db
from backend.core.models import Scan, Finding

router = APIRouter()
@router.get("/github/repositories")
def get_github_repositories():
    try:
        repositories = list_installation_repositories()

        return {
            "total": len(repositories),
            "repositories": repositories
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Could not retrieve GitHub repositories: {str(error)}"
        )

class GitHubScanRequest(BaseModel):
    repository_full_name: str
    branch: str | None = None


@router.post("/scan")
async def scan_config(
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    if not file.filename.lower().endswith((".yaml", ".yml")):
        raise HTTPException(
            status_code=400,
            detail="Only YAML files are supported."
        )

    content = await file.read()

    if not content:
        raise HTTPException(
            status_code=400,
            detail="Uploaded file is empty."
        )

    try:
        yaml_content = yaml.safe_load(content)

        if not isinstance(yaml_content, dict):
            raise ValueError("Expected a Kubernetes YAML object.")

        if not yaml_content.get("apiVersion"):
            raise ValueError("Missing Kubernetes apiVersion.")

        if not yaml_content.get("kind"):
            raise ValueError("Missing Kubernetes kind.")

        metadata = yaml_content.get("metadata")

        if not isinstance(metadata, dict):
            raise ValueError("Kubernetes metadata must be an object.")

        if not metadata.get("name"):
            raise ValueError("Kubernetes resource name is required.")

    except yaml.YAMLError:
        raise HTTPException(
            status_code=400,
            detail="Invalid YAML file."
        )

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    try:
        scan_results = scan_kubernetes_config(content)

        new_scan = Scan(
            filename=file.filename,
            resource_kind=yaml_content.get("kind"),
            resource_name=yaml_content.get("metadata", {}).get("name"),
            status="completed",
            total_findings=scan_results["total_findings"]
        )

        db.add(new_scan)
        db.flush()

        for item in scan_results["findings"]:
            new_finding = Finding(
                scan_id=new_scan.id,
                finding_code=item.get("id"),
                title=item.get("title"),
                severity=item.get("severity"),
                risk_score=item.get("risk_score"),
                description=item.get("description"),
                resolution=item.get("resolution"),
                resource=item.get("resource"),
                start_line=item.get("start_line"),
                end_line=item.get("end_line")
            )

            db.add(new_finding)

        db.commit()
        db.refresh(new_scan)

        return {
            "scan_id": new_scan.id,
            "filename": file.filename,
            "status": "completed",
            "kind": new_scan.resource_kind,
            "name": new_scan.resource_name,
            **scan_results
        }

    except RuntimeError as error:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )

    except Exception as error:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Scan failed: {str(error)}"
        )



@router.post("/scan/github")
async def scan_github(
    request: GitHubScanRequest,
    db: Session = Depends(get_db)
):
    repository = request.repository_full_name.strip()
    branch = request.branch.strip() if request.branch else None

    if not re.fullmatch(
        r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",
        repository
    ):
        raise HTTPException(
            status_code=400,
            detail="Repository must use the format owner/repository."
        )

    if branch == "":
        branch = None

    try:
        result = scan_github_repository(
            repository_full_name=repository,
            branch=branch
        )

        if result["total_files_scanned"] == 0:
            raise HTTPException(
                status_code=422,
                detail={
                    "message": "No Kubernetes configuration files were successfully scanned.",
                    "scan_errors": result["scan_errors"],
                    "total_files_found": result["total_files_found"]
                }
            )

        # Save repository scan metadata.
        new_scan = Scan(
            filename=f"{repository}@{result['branch']}",
            resource_kind="GitHub Repository",
            resource_name=repository,
            status=(
                "completed"
                if not result["scan_errors"]
                else "partially_completed"
            ),
            total_findings=result["total_findings"]
        )

        db.add(new_scan)
        db.flush()

        # Save every finding.
        for item in result["findings"]:
            source_file = item.get("source_file", "unknown")

            new_finding = Finding(
                scan_id=new_scan.id,
                finding_code=item.get("id"),
                title=item.get("title"),
                severity=item.get("severity"),
                risk_score=item.get("risk_score"),
                description=item.get("description"),
                resolution=item.get("resolution"),
                resource=f"{source_file} :: {item.get('resource', '')}",
                start_line=item.get("start_line"),
                end_line=item.get("end_line")
            )

            db.add(new_finding)

        db.commit()
        db.refresh(new_scan)

        return {
            "scan_id": new_scan.id,
            "status": new_scan.status,
            **result
        }

    except HTTPException:
        db.rollback()
        raise

    except Exception as error:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"GitHub repository scan failed: {str(error)}"
        )
