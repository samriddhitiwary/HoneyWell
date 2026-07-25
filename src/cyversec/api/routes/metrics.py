from fastapi import APIRouter, Depends

from cyversec.services.metrics_service import MetricsService
from cyversec.api.dependencies import get_metrics_service

router = APIRouter(prefix="/api/v1/metrics", tags=["Metrics"])

@router.get("/overview")
def get_overview(service: MetricsService = Depends(get_metrics_service)):
    """Compiles overall system summary counters for dashboard displays."""
    return service.get_overview_metrics()
