import os
import json
import pandas as pd
from pathlib import Path
from cyversec.storage.database import SessionLocal, init_db
from cyversec.storage.models import EntityProfileModel
from cyversec.services.event_service import EventService
from cyversec.profiling.peer_profiles import compile_peer_profiles

def main():
    project_root = Path(__file__).resolve().parents[1]
    
    # 1. Initialize tables
    print("Initializing SQLite database tables...")
    init_db()
    
    # 2. Seed Profiles
    profiles_path = project_root / "data" / "raw" / "entity_profiles.json"
    if not profiles_path.exists():
        print("Data files missing. Run generate_data.py first.")
        return
        
    db = SessionLocal()
    try:
        with open(profiles_path, "r") as f:
            profiles = json.load(f)
            
        print(f"Seeding {len(profiles)} entity profiles...")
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
        
        # 3. Seed initial events
        raw_events_path = project_root / "data" / "raw" / "raw_events.csv"
        df = pd.read_csv(raw_events_path)
        
        # Compile peers
        peers = compile_peer_profiles(profiles)
        
        event_service = EventService(db, peers)
        
        # Seed first 500 events to bootstrap initial history
        seed_count = min(500, len(df))
        print(f"Seeding first {seed_count} events to database...")
        for _, row in df.head(seed_count).iterrows():
            row_dict = row.to_dict()
            # Clean nan values
            for k, v in row_dict.items():
                if pd.isna(v):
                    row_dict[k] = None
            event_service.process_and_score_event(row_dict)
            
        print("Database seeded successfully!")
    finally:
        db.close()

if __name__ == "__main__":
    main()
