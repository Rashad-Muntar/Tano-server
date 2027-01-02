import logging
import os
from time import time_ns
from uuid import UUID

from sqlalchemy.exc import OperationalError

from tano.bootstrap import database_engine
from tano.messaging import DETECT_EVENT_TASK, INVESTIGATE_TASK, create_broker
from tano.modules.agents.triage.agent import TriageFailed
from tano.modules.agents.triage.ollama import MODEL, infer
from tano.modules.audit.postgres import append_event
from tano.modules.investigation.application.workflow import run_triage
from tano.modules.investigation.infrastructure.postgres import audit_model_use, claim_investigation, finish_investigation
from tano.modules.observability.langfuse import load_langfuse
from tano.processing import process_event

logger = logging.getLogger(__name__)
app = create_broker()
engine = database_engine(os.environ["TANO_DATABASE_URL_FILE"])
langfuse = load_langfuse(os.getenv("TANO_LANGFUSE_SETTINGS_FILE"))


@app.task(name=DETECT_EVENT_TASK, bind=True, acks_late=True, reject_on_worker_lost=True, max_retries=3)
def detect_event(task, event_id: str) -> None:
    identity = UUID(event_id)
    try:
        outcome = process_event(engine, identity, audit=append_event)
    except OperationalError:
        logger.warning("Detection database unavailable event_id=%s", identity)
        raise task.retry(countdown=2) from None

    if outcome is not None:
        logger.info("Detection completed event_id=%s outcome=%s", identity, outcome)


@app.task(name=INVESTIGATE_TASK, bind=True, acks_late=True, reject_on_worker_lost=True, max_retries=3)
def investigate(task, investigation_id: str) -> None:
    identity = UUID(investigation_id)
    try:
        claim = claim_investigation(engine, identity, audit=append_event)
        if claim is None:
            return
        started_at, evidence = claim

        def infer_for_run(selected, priority):
            audit_model_use(engine, identity, started_at, "started", append_event)
            model_started_ns = time_ns()
            try:
                model_result = infer(os.getenv("TANO_OLLAMA_URL", ""), selected, priority)
            except Exception:
                audit_model_use(engine, identity, started_at, "failed", append_event)
                if langfuse is not None:
                    langfuse.record_generation(model_started_ns, MODEL, None)
                raise
            audit_model_use(engine, identity, started_at, "succeeded", append_event)
            if langfuse is not None:
                langfuse.record_generation(
                    model_started_ns, MODEL, (model_result.input_tokens, model_result.output_tokens),
                )
            return model_result

        try:
            result = run_triage(evidence, infer_for_run)
        except OperationalError:
            raise
        except TriageFailed as exc:
            finish_investigation(engine, identity, started_at, error=str(exc), audit=append_event)
            logger.warning("Triage failed investigation_id=%s reason=%s", identity, str(exc))
        except Exception:
            finish_investigation(engine, identity, started_at, error="triage_failed", audit=append_event)
            logger.error("Triage failed investigation_id=%s", identity)
        else:
            finish_investigation(engine, identity, started_at, result=result, audit=append_event)
            logger.info("Triage completed investigation_id=%s", identity)
    except OperationalError:
        logger.warning("Triage database unavailable investigation_id=%s", identity)
        raise task.retry(countdown=2) from None
