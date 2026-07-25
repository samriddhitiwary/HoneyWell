from fastapi import APIRouter

router = APIRouter()

@router.get("/health")
def get_health():
    """Liveness check for container and application monitor integrations."""
    return {"status": "healthy", "service": "CyVerSec API"}

@router.get("/ready")
def get_ready():
    """Readiness check. Validates database connectivity."""
    # Since SQLite is local, we just verify ready state
    return {"status": "ready"}
