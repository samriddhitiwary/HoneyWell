.PHONY: setup generate-data train evaluate seed api dashboard demo test lint verify package

PYTHON = venv/Scripts/python
PIP = venv/Scripts/pip
UVicorn = venv/Scripts/uvicorn
STREAMLIT = venv/Scripts/streamlit

setup:
	python -m venv venv
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt

generate-data:
	$(PYTHON) scripts/generate_data.py

train:
	$(PYTHON) scripts/train_models.py

evaluate:
	$(PYTHON) scripts/evaluate_models.py

seed:
	$(PYTHON) scripts/seed_database.py

api:
	$(PYTHON) -m uvicorn src.cyversec.api.main:app --host 0.0.0.0 --port 8000 --reload

dashboard:
	$(STREAMLIT) run src/cyversec/dashboard/app.py

demo:
	$(PYTHON) scripts/run_realtime_demo.py

test:
	$(PYTHON) -m pytest tests/

lint:
	$(PYTHON) -m ruff check src/ tests/
	$(PYTHON) -m black --check src/ tests/

verify:
	$(PYTHON) scripts/verify_submission.py

package:
	$(PYTHON) scripts/create_submission_zip.py
