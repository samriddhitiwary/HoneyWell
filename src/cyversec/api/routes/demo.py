import json
import random
import pandas as pd
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Any, List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from cyversec.storage.database import get_db, init_db, Base, engine
from cyversec.storage.models import EventModel, AlertModel, EntityProfileModel, FeedbackModel, DriftEventModel
from cyversec.services.event_service import EventService
from cyversec.api.dependencies import get_event_service, get_compiled_peers
from cyversec.data_generation.attack_injector import (
    inject_brute_force,
    inject_impossible_travel,
    inject_credential_misuse,
    inject_lateral_movement,
    inject_device_spoofing,
    inject_low_slow_exfiltration,
    inject_insider_drift
)
from cyversec.data_generation.normal_generator import generate_normal_event

router = APIRouter(prefix="/api/v1/demo", tags=["Demo"])

@router.post("/reset")
def reset_database(db: Session = Depends(get_db)):
    """Resets the SQLite database tables completely."""
    try:
        # Close connections and drop
        Base.metadata.drop_all(bind=engine)
        init_db()
        return {"status": "success", "detail": "Database reset and schemas re-initialized."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Database reset failed: {str(e)}")

@router.post("/seed")
def seed_database(
    db: Session = Depends(get_db),
    event_service: EventService = Depends(get_event_service)
):
    """Seeds the database with generated features and profiles."""
    project_root = Path(__file__).resolve().parents[4] if "__file__" in globals() else Path(".")
    raw_file = project_root / "data" / "raw" / "raw_events.csv"
    profiles_file = project_root / "data" / "raw" / "entity_profiles.json"
    
    if not raw_file.exists() or not profiles_file.exists():
        raise HTTPException(status_code=400, detail="Generated raw files missing. Run generate-data first.")
        
    try:
        # Load and seed profiles
        with open(profiles_file, "r") as f:
            profiles = json.load(f)
            
        for eid, p in profiles.items():
            db_profile = db.query(EntityProfileModel).filter(EntityProfileModel.entity_id == eid).first()
            if not db_profile:
                db_profile = EntityProfileModel(
                    entity_id=eid,
                    entity_type=p["entity_type"],
                    profile_data=json.dumps(p, default=str),
                    profile_confidence=p.get("profile_confidence", 0.95),
                    profile_maturity=p.get("profile_maturity", "established"),
                    version=p.get("version", "1.0.0")
                )
                db.add(db_profile)
        db.commit()
        
        # Load raw events dataframe
        df = pd.read_csv(raw_file)
        
        # Seed first 1000 events to populate baseline sequence databases quickly
        seed_count = min(1000, len(df))
        df_seed = df.head(seed_count)
        
        for _, row in df_seed.iterrows():
            # Scoring each will populate events and trigger alerts
            row_dict = row.to_dict()
            # Clean floats / types
            for k, v in row_dict.items():
                if pd.isna(v):
                    row_dict[k] = None
            event_service.process_and_score_event(row_dict)
            
        return {"status": "success", "detail": f"Seeded {seed_count} events and profiles."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Database seeding failed: {str(e)}")

@router.post("/run-scenario/{scenario}")
def run_scenario(
    scenario: str,
    event_service: EventService = Depends(get_event_service),
    db: Session = Depends(get_db)
):
    """Generates and scores an event block matching target attack vectors."""
    # Load profiles
    project_root = Path(__file__).resolve().parents[4] if "__file__" in globals() else Path(".")
    profiles_file = project_root / "data" / "raw" / "entity_profiles.json"
    
    if not profiles_file.exists():
        raise HTTPException(status_code=400, detail="Entity profiles not generated. Seed first.")
        
    with open(profiles_file, "r") as f:
        profiles = json.load(f)
        
    users = [p for p in profiles.values() if p["entity_type"] == "user"]
    edgs = [p for p in profiles.values() if p["entity_type"] == "device"]
    
    if not users or not edgs:
        raise HTTPException(status_code=400, detail="Invalid profile database.")
        
    camp_id = f"CAMP-DEMO-{random.randint(100, 999)}"
    now = datetime.now()
    
    events = []
    if scenario == "normal":
        tgt = random.choice(users)
        evt = generate_normal_event(tgt, now)
        evt.update({"label": False, "anomaly_type": "normal", "attack_campaign_id": None})
        events = [evt]
    elif scenario == "brute_force":
        tgt = random.choice(users)
        events = inject_brute_force(tgt, now, camp_id)
    elif scenario == "impossible_travel":
        tgt = random.choice(users)
        # Fetch last normal event for this user from DB to compute velocity
        last_evt = db.query(EventModel).filter(EventModel.entity_id == tgt["entity_id"]).order_by(EventModel.timestamp.desc()).first()
        if not last_evt:
            # Generate fake prior event
            last_evt = generate_normal_event(tgt, now - timedelta(hours=2))
        else:
            # Map object to dict
            last_evt = {c.name: getattr(last_evt, c.name) for c in last_evt.__table__.columns}
        events = inject_impossible_travel(tgt, now, camp_id, last_evt)
    elif scenario == "credential_misuse":
        tgt = random.choice(users)
        events = inject_credential_misuse(tgt, now, camp_id)
    elif scenario == "lateral_movement":
        tgt = random.choice(users)
        events = inject_lateral_movement(tgt, now, camp_id)
    elif scenario == "device_spoofing":
        tgt = random.choice(edgs)
        events = inject_device_spoofing(tgt, now, camp_id)
    elif scenario == "low_and_slow_exfiltration":
        tgt = random.choice(users)
        events = inject_low_slow_exfiltration(tgt, now, camp_id)
    elif scenario == "insider_drift":
        tgt = random.choice(users)
        events = inject_insider_drift(tgt, now, camp_id)
    else:
        raise HTTPException(status_code=400, detail=f"Unknown scenario category: {scenario}")
        
    responses = []
    for evt in events:
        # Clean pandas nan and map types
        for k, v in evt.items():
            if pd.isna(v):
                evt[k] = None
        resp = event_service.process_and_score_event(evt)
        responses.append(resp.model_dump())
        
    return {"status": "success", "scenario": scenario, "events_processed": len(events), "responses": responses}
