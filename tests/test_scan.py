
import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.main import app
from backend.core.database import Base, get_db


# Create a fresh in-memory database for each test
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

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


# Test 1: Reject an empty YAML file
def test_empty_file(client):
    response = client.post(
        "/scan",
        files={
            "file": ("deployment.yaml", b"", "application/yaml")
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Uploaded file is empty."


# Test 2: Reject invalid YAML
def test_invalid_yaml(client):
    response = client.post(
        "/scan",
        files={
            "file": (
                "deployment.yaml",
                b"invalid: [yaml",
                "application/yaml",
            )
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid YAML file."


# Test 3: Reject YAML without apiVersion
def test_missing_api_version(client):
    content = b"""
kind: Deployment
metadata:
  name: test-app
"""

    response = client.post(
        "/scan",
        files={
            "file": ("deployment.yaml", content, "application/yaml")
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Missing Kubernetes apiVersion."


# Test 4: Reject Kubernetes resources without a name
def test_missing_resource_name(client):
    content = b"""
apiVersion: apps/v1
kind: Deployment
metadata: {}
"""

    response = client.post(
        "/scan",
        files={
            "file": ("deployment.yaml", content, "application/yaml")
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Kubernetes resource name is required."


# Test 5: Successfully scan a valid Kubernetes YAML file
def test_valid_kubernetes_scan(client):
    from pathlib import Path

    sample_file = Path("sample_configs/deployment.yaml")

    with sample_file.open("rb") as file:
        response = client.post(
            "/scan",
            files={
                "file": (
                    "deployment.yaml",
                    file,
                    "application/yaml",
                )
            },
        )

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "completed"
    assert data["kind"] == "Deployment"
    assert data["name"] == "insecure-app"
    assert data["total_findings"] > 0
    assert len(data["findings"]) > 0
