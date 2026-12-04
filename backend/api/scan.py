from fastapi import APIRouter, UploadFile, File, HTTPException, Depends
from sqlalchemy.orm import Session
import yaml

from backend.services.trivy_service import scan_kubernetes_config
from backend.core.database import get_db
from backend.core.models import Scan, Finding

router = APIRouter()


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
        raise HTTPException(status_code=400, detail="Invalid YAML file.")
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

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
        raise HTTPException(status_code=500, detail=str(error))
    except Exception:
        db.rollback()
        raise
