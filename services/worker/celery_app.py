from celery import Celery

from apps.api.aegis.config import settings

s = settings()
celery = Celery("droidlens", broker=s.redis_url, backend=s.redis_url, include=["services.worker.tasks"])
celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_track_started=True,
    task_time_limit=900,
    task_soft_time_limit=840,
    broker_connection_retry_on_startup=True,
    broker_transport_options={"visibility_timeout": 1200},
    task_always_eager=s.eager_tasks,
    task_eager_propagates=True,
    task_routes={
        "aegis.ai": {"queue": "ai"},
        "aegis.enrich": {"queue": "enrichment"},
        "aegis.report": {"queue": "reports"},
        "aegis.sandbox": {"queue": "sandbox"},
    },
    beat_schedule={
        "recover-stages": {"task": "aegis.recover", "schedule": 60.0},
        # Deletes APK files whose checks are finished (services/analysis/file_cleanup.py).
        "delete-finished-files": {"task": "aegis.cleanup_files", "schedule": 600.0},
    },
)
