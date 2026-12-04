from fastapi import FastAPI
from backend.api.scan import router as scan_router
from backend.api.history import router as history_router

app = FastAPI(
    title="KubeRisk API",
    description="Cloud and Kubernetes Configuration Security Platform",
    version="0.1.0",
)

app.include_router(scan_router)
app.include_router(history_router)


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "kuberisk-api"
    }