import logging
import os
from functools import partial
from uuid import UUID

from sqlalchemy.exc import OperationalError

from tano.bootstrap import database_engine
from tano.messaging import DETECT_EVENT_TASK, INVESTIGATE_TASK, create_broker
from tano.modules.agents.triage.agent import TriageFailed
from tano.modules.agents.triage.ollama import infer
from tano.modules.investigation.application.workflow import run_triage
from tano.modules.investigation.infrastructure.postgres import claim_investigation, finish_investigation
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


@app.task(name=INVESTIGATE_TASK, bind=True, acks_late=True, reject_on_worker_lost=True, max_retries=3)
def investigate(task, investigation_id: str) -> None:
    identity = UUID(investigation_id)
    try:
        evidence = claim_investigation(engine, identity)
        if evidence is None:
            return
        try:
            result = run_triage(evidence, partial(infer, os.getenv("TANO_OLLAMA_URL", "")))
        except TriageFailed as exc:
            finish_investigation(engine, identity, error=str(exc))
            logger.warning("Triage failed investigation_id=%s reason=%s", identity, str(exc))
        except Exception:
            finish_investigation(engine, identity, error="triage_failed")
            logger.error("Triage failed investigation_id=%s", identity)
        else:
            finish_investigation(engine, identity, result=result)
            logger.info("Triage completed investigation_id=%s", identity)
    except OperationalError:
        logger.warning("Triage database unavailable investigation_id=%s", identity)
        raise task.retry(countdown=2) from None
