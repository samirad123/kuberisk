
from datetime import datetime
from pydantic import BaseModel, ConfigDict


class FindingResponse(BaseModel):
    id: str | None = None
    title: str | None = None
    severity: str | None = None
    risk_score: int | None = None
    description: str | None = None
    resolution: str | None = None
    resource: str | None = None


class ScanSummaryResponse(BaseModel):
    scan_id: int
    filename: str
    kind: str | None = None
    name: str | None = None
    status: str
    total_findings: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ScanDetailResponse(ScanSummaryResponse):
    findings: list[FindingResponse] = []
