from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.workers.celery_app import ping

app = FastAPI(title="Fraud Detector", version="0.1.0")


@app.get("/health")
def health():
    """Liveness: процес API живий."""
    return {"status": "ok"}


@app.get("/health/ready")
def ready(db: Session = Depends(get_db)):
    """Readiness: є з'єднання з PostgreSQL."""
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        raise HTTPException(status_code=503, detail="database unavailable")
    return {"status": "ok", "database": "up"}


@app.get("/health/worker")
def worker():
    """Перевіряє весь ланцюг API -> RabbitMQ -> Celery worker -> Redis."""
    try:
        result = ping.delay().get(timeout=5)
    except Exception:
        raise HTTPException(status_code=503, detail="worker unavailable")
    return {"status": "ok", "worker": result}
