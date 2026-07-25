import os
import sys
import subprocess
import venv
from pathlib import Path

def check_python_version():
    """Ensures that the current python interpreter is 3.11 or later."""
    major, minor = sys.version_info[:2]
    print(f"Checking Python version: {sys.version}")
    if (major, minor) < (3, 11):
        print("Error: Python 3.11 or later is required for this project.")
        sys.exit(1)
    print("Python version is compatible.")

def create_virtual_env(venv_dir: Path):
    """Creates a virtual environment if it does not already exist."""
    if venv_dir.exists():
        print(f"Virtual environment already exists at {venv_dir}")
        return
    print(f"Creating virtual environment at {venv_dir}...")
    venv.create(venv_dir, with_pip=True)
    print("Virtual environment created.")

def install_requirements(venv_dir: Path):
    """Installs dependencies from requirements.txt."""
    print("Installing requirements.txt dependencies...")
    
    # Determine python and pip executable paths inside the venv
    if os.name == "nt":
        python_path = venv_dir / "Scripts" / "python.exe"
        pip_path = venv_dir / "Scripts" / "pip.exe"
    else:
        python_path = venv_dir / "bin" / "python"
        pip_path = venv_dir / "bin" / "pip"

    if not python_path.exists():
        print(f"Error: python executable not found at {python_path}")
        sys.exit(1)

    # Upgrade pip using python -m pip to avoid locking executable on Windows
    subprocess.run([str(python_path), "-m", "pip", "install", "--upgrade", "pip"], check=True)
    
    # Install dependencies
    requirements_path = Path(__file__).resolve().parents[1] / "requirements.txt"
    if not requirements_path.exists():
        print(f"Error: requirements.txt not found at {requirements_path}")
        sys.exit(1)

    subprocess.run([str(pip_path), "install", "-r", str(requirements_path)], check=True)
    print("Dependencies installed successfully.")

def main():
    check_python_version()
    
    project_root = Path(__file__).resolve().parents[1]
    venv_dir = project_root / "venv"
    
    create_virtual_env(venv_dir)
    install_requirements(venv_dir)
    
    print("\nProject environment setup complete!")
    if os.name == "nt":
        print(f"To activate, run: venv\\Scripts\\activate.bat")
    else:
        print(f"To activate, run: source venv/bin/activate")

if __name__ == "__main__":
    main()
