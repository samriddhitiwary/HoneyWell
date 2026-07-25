from fastapi import APIRouter, Depends, HTTPException, Query
from typing import List, Optional

from cyversec.services.entity_service import EntityService
from cyversec.api.dependencies import get_entity_service

router = APIRouter(prefix="/api/v1/entities", tags=["Entities"])

@router.get("")
def get_entities(
    entity_type: Optional[str] = Query(None, description="user | service_account | device"),
    service: EntityService = Depends(get_entity_service)
):
    """Retrieves all registered entity profiles summary."""
    return service.get_entities(entity_type)

@router.get("/{entity_id}/profile")
def get_profile(
    entity_id: str,
    service: EntityService = Depends(get_entity_service)
):
    """Retrieves entity behavioral baseline profile details."""
    p = service.get_entity_profile(entity_id)
    if not p:
        raise HTTPException(status_code=404, detail="Entity profile not found")
    return p

@router.get("/{entity_id}/timeline")
def get_timeline(
    entity_id: str,
    limit: int = 50,
    service: EntityService = Depends(get_entity_service)
):
    """Retrieves chronological events sequence logged for the entity."""
    events = service.get_entity_timeline(entity_id, limit)
    
    results = []
    for e in events:
        results.append({
            "event_id": e.event_id,
            "session_id": e.session_id,
            "entity_id": e.entity_id,
            "entity_type": e.entity_type,
            "timestamp": e.timestamp.isoformat(),
            "source_ip": e.source_ip,
            "country": e.country,
            "city": e.city,
            "resource_accessed": e.resource_accessed,
            "resource_type": e.resource_type,
            "resource_sensitivity": e.resource_sensitivity,
            "action": e.action,
            "auth_method": e.auth_method,
            "auth_status": e.auth_status,
            "session_duration_seconds": e.session_duration_seconds,
            "bytes_transferred": e.bytes_transferred,
            "device_id": e.device_id,
            "device_fingerprint": e.device_fingerprint,
            "os_or_firmware": e.os_or_firmware,
            "mac_hash": e.mac_hash,
            "protocol": e.protocol,
            "risk_score": e.risk_score
        })
    return results

@router.get("/{entity_id}/relationships")
def get_relationships(
    entity_id: str,
    service: EntityService = Depends(get_entity_service)
):
    """Retrieves nodes and edges mapping entity connection history."""
    return service.get_entity_relationships(entity_id)
