import os
import zipfile
from pathlib import Path

def package_submission():
    project_root = Path(__file__).resolve().parents[1]
    dist_dir = project_root / "dist"
    dist_dir.mkdir(exist_ok=True)
    
    zip_path = dist_dir / "CyVerSec_Honeywell_Submission.zip"
    
    print(f"Creating submission package at {zip_path}...")
    
    # Required files/directories list to bundle
    include_paths = [
        "src/cyversec",
        "config",
        "scripts",
        "data/raw/entity_profiles.json",
        "data/raw/dataset_stats.json",
        "data/raw/raw_events.csv",
        "data/ground_truth/event_labels.csv",
        "models_store",
        "reports",
        "artifacts",
        "requirements.txt",
        "pyproject.toml",
        ".env.example",
        ".gitignore",
        "Makefile",
        "Dockerfile",
        "docker-compose.yml",
        "README.md",
        "LICENSE"
    ]
    
    missing_critical = []
    
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
        for rel_path in include_paths:
            full_path = project_root / rel_path
            if not full_path.exists():
                print(f"Warning: Include path {rel_path} does not exist.")
                if "data" in rel_path or "models" in rel_path:
                    missing_critical.append(rel_path)
                continue
                
            if full_path.is_file():
                zipf.write(full_path, rel_path)
            else:
                for root, dirs, files in os.walk(full_path):
                    for file in files:
                        file_path = Path(root) / file
                        # Exclude cache directories
                        if "__pycache__" in str(file_path) or ".pytest_cache" in str(file_path):
                            continue
                        arcname = os.path.relpath(file_path, project_root)
                        zipf.write(file_path, arcname)
                        
    if missing_critical:
        print(f"Error: Packaging failed. Missing critical files/dirs: {missing_critical}")
        return False
        
    print(f"Submission package successfully created! Size: {zip_path.stat().st_size / 1024 / 1024:.2f} MB")
    return True

if __name__ == "__main__":
    package_submission()
