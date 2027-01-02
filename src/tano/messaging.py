import os
from pathlib import Path
from uuid import UUID

from celery import Celery
from kombu.exceptions import OperationalError
from redis import Redis
from redis.exceptions import RedisError

from tano.modules.ingestion.application.ingest import EventQueueUnavailable

DETECTION_QUEUE = "tano-detection"
DETECT_EVENT_TASK = "tano.detect_event"
INVESTIGATE_TASK = "tano.investigate"
# Allow bounded investigations to finish before Redis reclaims an unacknowledged delivery.
VISIBILITY_TIMEOUT_SECONDS = 150


def create_broker() -> Celery:
    try:
        url = Path(os.environ["TANO_BROKER_URL_FILE"]).read_text(encoding="utf-8").strip()
    except (KeyError, OSError, UnicodeError):
        raise RuntimeError("Could not load the local Redis broker settings") from None
    if not url.startswith("redis://") or "@" not in url:
        raise RuntimeError("The lab broker requires an authenticated Redis URL")

    broker = Celery("tano", broker=url)
    broker.conf.update(
        accept_content=["json"],
        task_serializer="json",
        task_ignore_result=True,
        task_default_queue=DETECTION_QUEUE,
        broker_connection_max_retries=5,
        broker_transport_options={
            "socket_connect_timeout": 2,
            "socket_timeout": 2,
            "visibility_timeout": VISIBILITY_TIMEOUT_SECONDS,
        },
        worker_prefetch_multiplier=1,
    )
    return broker


def queue_depth(broker: Celery) -> int | None:
    try:
        with Redis.from_url(broker.conf.broker_url, socket_connect_timeout=1, socket_timeout=1) as client:
            return client.llen(DETECTION_QUEUE)
    except (RedisError, OSError):
        return None


def enqueue_event(broker: Celery, event_id: UUID) -> None:
    publish(broker, DETECT_EVENT_TASK, event_id)


def enqueue_investigation(broker: Celery, identity: UUID) -> None:
    publish(broker, INVESTIGATE_TASK, identity)


def publish(broker: Celery, task: str, identity: UUID) -> None:
    try:
        broker.send_task(task, args=[str(identity)], retry=False)
    except (OperationalError, RedisError, OSError):
        raise EventQueueUnavailable from None
