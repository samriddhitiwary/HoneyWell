from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from cyversec.storage.database import init_db
from cyversec.api.routes import health, events, alerts, entities, feedback, metrics, demo
from cyversec.settings import settings

app = FastAPI(
    title="CyVerSec API",
    description="Explainable AI for Adaptive Behavioral Threat Detection",
    version="1.0.0"
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Startup DB initialization
@app.on_event("startup")
def startup_event():
    """Initializes schemas and loads model configurations."""
    init_db()
    print("Database tables initialized successfully.")

# Register routes
app.include_router(health.router)
app.include_router(events.router)
app.include_router(alerts.router)
app.include_router(entities.router)
app.include_router(feedback.router)
app.include_router(metrics.router)
app.include_router(demo.router)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
