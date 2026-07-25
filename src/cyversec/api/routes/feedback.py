from fastapi import APIRouter, Depends, HTTPException
from typing import List

from cyversec.api.schemas import FeedbackCreateSchema
from cyversec.services.feedback_service import FeedbackService
from cyversec.api.dependencies import get_feedback_service

router = APIRouter(prefix="/api/v1/feedback", tags=["Feedback"])

@router.post("")
def submit_feedback(
    feedback: FeedbackCreateSchema,
    service: FeedbackService = Depends(get_feedback_service)
):
    """Submits analyst feedback for a given alert ID."""
    try:
        fb = service.submit_feedback(
            alert_id=feedback.alert_id,
            category=feedback.category,
            notes=feedback.notes,
            analyst_username=feedback.analyst_username
        )
        return {"status": "success", "feedback_id": fb.feedback_id}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Feedback submission failed: {str(e)}")

@router.get("")
def get_feedbacks(
    service: FeedbackService = Depends(get_feedback_service)
):
    """Retrieves all feedback records logged by analysts."""
    feedbacks = service.get_feedbacks()
    results = []
    for f in feedbacks:
        results.append({
            "feedback_id": f.feedback_id,
            "alert_id": f.alert_id,
            "category": f.category,
            "notes": f.notes,
            "analyst_username": f.analyst_username,
            "timestamp": f.timestamp.isoformat() if f.timestamp else None
        })
    return results
