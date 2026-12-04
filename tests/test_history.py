import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.main import app
from backend.core.database import Base, get_db
from backend.core.models import Scan, Finding


@pytest.fixture
def client():
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine,
    )

    Base.metadata.create_all(bind=test_engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=test_engine)
    test_engine.dispose()


def test_list_scans(client):
    response = client.get("/scans")

    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_get_scan_with_findings(client):
    db = next(app.dependency_overrides[get_db]())

    scan = Scan(
        filename="deployment.yaml",
        resource_kind="Deployment",
        resource_name="test-app",
        status="completed",
        total_findings=1,
    )

    db.add(scan)
    db.flush()

    finding = Finding(
        scan_id=scan.id,
        finding_code="KSV-0017",
        title="Privileged",
        severity="HIGH",
        risk_score=10,
        description="Privileged container detected.",
        resolution="Set privileged to false.",
        resource="deployment.yaml",
    )

    db.add(finding)
    db.commit()

    scan_id = scan.id
    db.close()

    response = client.get(f"/scans/{scan_id}")

    assert response.status_code == 200
    assert response.json()["scan_id"] == scan_id
    assert len(response.json()["findings"]) == 1
    assert response.json()["findings"][0]["id"] == "KSV-0017"


def test_get_nonexistent_scan(client):
    response = client.get("/scans/99999")

    assert response.status_code == 404
    assert response.json()["detail"] == "Scan not found."
