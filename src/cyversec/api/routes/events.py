from fastapi import APIRouter, Depends, HTTPException
from typing import List, Dict, Any

from cyversec.data_generation.schemas import RawEventSchema, EventScoringResponse
from cyversec.services.event_service import EventService
from cyversec.api.dependencies import get_event_service

router = APIRouter(prefix="/api/v1/events", tags=["Events"])

@router.post("/score", response_model=EventScoringResponse)
def score_event(
    event: RawEventSchema,
    service: EventService = Depends(get_event_service)
):
    """Scores a single incoming behavioral event log and stores it."""
    try:
        raw_dict = event.model_dump()
        return service.process_and_score_event(raw_dict)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Inference error: {str(e)}")

@router.post("/batch-score", response_model=List[EventScoringResponse])
def batch_score_events(
    events: List[RawEventSchema],
    service: EventService = Depends(get_event_service)
):
    """Scores a batch of events sequentially."""
    responses = []
    for event in events:
        try:
            raw_dict = event.model_dump()
            resp = service.process_and_score_event(raw_dict)
            responses.append(resp)
        except Exception as e:
            # Continue processing others, but log error
            print(f"Failed to score event {event.event_id}: {e}")
    return responses
