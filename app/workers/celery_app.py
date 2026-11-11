from celery import Celery

from app.core.config import settings

celery_app = Celery("fraud", broker=settings.celery_broker_url, backend=settings.redis_url)


@celery_app.task(name="ping")
def ping():
    return "pong"
