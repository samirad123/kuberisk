from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    ForeignKey,
    Text,
)
from sqlalchemy.orm import relationship

from backend.core.database import Base


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(255), nullable=False)
    resource_kind = Column(String(100))
    resource_name = Column(String(255))
    status = Column(String(50), default="completed")
    total_findings = Column(Integer, default=0)
    created_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    findings = relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan"
    )


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)

    finding_code = Column(String(100))
    title = Column(String(500))
    severity = Column(String(50))
    risk_score = Column(Integer)
    description = Column(Text)
    resolution = Column(Text)
    resource = Column(String(500))
    start_line = Column(Integer)
    end_line = Column(Integer)

    scan = relationship("Scan", back_populates="findings")
