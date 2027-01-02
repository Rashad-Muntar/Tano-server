import logging
import os
from uuid import UUID

from sqlalchemy.exc import OperationalError

from tano.bootstrap import database_engine
from tano.messaging import DETECT_EVENT_TASK, create_broker
from tano.processing import process_event

logger = logging.getLogger(__name__)
app = create_broker()
engine = database_engine(os.environ["TANO_DATABASE_URL_FILE"])


@app.task(name=DETECT_EVENT_TASK, bind=True, acks_late=True, reject_on_worker_lost=True, max_retries=3)
def detect_event(task, event_id: str) -> None:
    identity = UUID(event_id)
    try:
        outcome = process_event(engine, identity)
    except OperationalError:
        logger.warning("Detection database unavailable event_id=%s", identity)
        raise task.retry(countdown=2) from None

    if outcome is not None:
        logger.info("Detection completed event_id=%s outcome=%s", identity, outcome)
