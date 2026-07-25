from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from cyversec.settings import settings

# Create engine with thread pool support for SQLite multi-threading
engine = create_engine(
    settings.DATABASE_URL,
    connect_args={"check_same_thread": False} if "sqlite" in settings.DATABASE_URL else {}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def get_db():
    """Dependency for API routes providing a session scope."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def init_db():
    """Initializes schema and tables in the target database."""
    # Import models here to register them with metadata
    from cyversec.storage.models import EventModel, AlertModel, EntityProfileModel, FeedbackModel, DriftEventModel
    Base.metadata.create_all(bind=engine)
