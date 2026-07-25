import time
import argparse
import pandas as pd
import requests
from pathlib import Path

def main():
    parser = argparse.ArgumentParser(description="CyVerSec Real-time Stream Simulator")
    parser.add_argument("--speed", type=float, default=2.0, help="Events per second (default: 2.0)")
    parser.add_argument("--limit", type=int, default=50, help="Total events to simulate (default: 50)")
    parser.add_argument("--api-url", type=str, default="http://localhost:8000", help="FastAPI root URL")
    
    args = parser.parse_args()
    
    project_root = Path(__file__).resolve().parents[1]
    raw_events_path = project_root / "data" / "raw" / "raw_events.csv"
    
    if not raw_events_path.exists():
        print("Raw events not found. Run scripts/generate_data.py first.")
        return
        
    df = pd.read_csv(raw_events_path)
    
    # We skip the seeded first 500 events and simulate from event 501 onwards
    df_sim = df.iloc[500:].head(args.limit)
    
    print(f"Starting real-time simulation at {args.speed} events/sec targeting API {args.api_url}...")
    delay = 1.0 / args.speed
    
    for idx, row in df_sim.iterrows():
        row_dict = row.to_dict()
        # Clean floats / pandas nan
        for k, v in row_dict.items():
            if pd.isna(v):
                row_dict[k] = None
                
        # Call API
        try:
            r = requests.post(f"{args.api_url}/api/v1/events/score", json=row_dict, timeout=3)
            if r.status_code == 200:
                resp = r.json()
                print(f"[Sim] Event {row_dict['event_id']} scored. Risk Score: {resp['risk_score']} | Category: {resp['attack_category']} | Anomaly Detected: {resp['anomaly_detected']}")
            else:
                print(f"[Error] Failed to score event {row_dict['event_id']}: API returned status code {r.status_code}")
        except Exception as e:
            print(f"[Error] Failed to connect to API server: {e}")
            
        time.sleep(delay)
        
    print("Simulation stream completed.")

if __name__ == "__main__":
    main()
