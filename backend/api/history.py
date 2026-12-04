from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.core.database import get_db
from backend.core.models import Scan
from backend.schemas.history import (
    ScanSummaryResponse,
    ScanDetailResponse,
)

router = APIRouter()


@router.get("/scans", response_model=list[ScanSummaryResponse])
def list_scans(db: Session = Depends(get_db)):
    scans = db.query(Scan).order_by(Scan.created_at.desc()).all()

    return [
        {
            "scan_id": scan.id,
            "filename": scan.filename,
            "kind": scan.resource_kind,
            "name": scan.resource_name,
            "status": scan.status,
            "total_findings": scan.total_findings,
            "created_at": scan.created_at,
        }
        for scan in scans
    ]


@router.get("/scans/{scan_id}", response_model=ScanDetailResponse)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()

    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")

    return {
        "scan_id": scan.id,
        "filename": scan.filename,
        "kind": scan.resource_kind,
        "name": scan.resource_name,
        "status": scan.status,
        "total_findings": scan.total_findings,
        "created_at": scan.created_at,
        "findings": [
            {
                "id": finding.finding_code,
                "title": finding.title,
                "severity": finding.severity,
                "risk_score": finding.risk_score,
                "description": finding.description,
                "resolution": finding.resolution,
                "resource": finding.resource,
            }
            for finding in scan.findings
        ],
    }
