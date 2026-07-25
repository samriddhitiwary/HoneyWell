import argparse
import sys
from pathlib import Path
from cyversec.data_generation.generator import run_data_generation
from cyversec.data_generation.validation import validate_generated_data

def main():
    parser = argparse.ArgumentParser(description="CyVerSec Data Generator")
    parser.add_argument("--config", type=str, choices=["default", "development"], default="default",
                        help="Configuration style to load (default or development)")
    parser.add_argument("--fast", action="store_true", help="Force fast mode (fewer events)")
    
    args = parser.parse_args()
    
    config_override = {}
    if args.fast:
        config_override = {
            "data_generation": {
                "num_users": 30,
                "num_service_accounts": 6,
                "num_edge_devices": 20,
                "num_resources": 10,
                "duration_days": 5,
                "target_events": 5000,
                "anomaly_rate": 0.03,
                "fast_mode": True
            }
        }
    elif args.config == "development":
        config_override = {
            "data_generation": {
                "num_users": 30,
                "num_service_accounts": 6,
                "num_edge_devices": 20,
                "num_resources": 10,
                "duration_days": 5,
                "target_events": 5000,
                "anomaly_rate": 0.03,
                "fast_mode": True
            }
        }

    print(f"Starting data generation using configuration: {args.config}...")
    stats = run_data_generation(config_override)
    
    print("Running generated data validation checks...")
    val_results = validate_generated_data()
    
    if not val_results["validation_passed"]:
        print("Data validation FAILED! Details:")
        for err in val_results["errors"]:
            print(f" - {err}")
        sys.exit(1)
        
    print("Data generation and validation completed successfully!")

if __name__ == "__main__":
    main()
