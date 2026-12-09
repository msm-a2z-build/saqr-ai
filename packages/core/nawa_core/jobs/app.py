"""The Celery application.

Redis is the broker. `NAWA_REDIS_URL` points at it, so the same code runs against a local server, a
container, or a managed one without a code change. Nothing here holds a secret: the broker URL is
configuration, and the model keys stay in the keystore the worker reads at run time.
"""
from __future__ import annotations

import os

from celery import Celery

DEFAULT_BROKER = "redis://127.0.0.1:6379/0"


def broker_url(explicit: str | None = None) -> str:
    return explicit or os.environ.get("NAWA_REDIS_URL") or DEFAULT_BROKER


def make_app(broker: str | None = None, eager: bool = False) -> Celery:
    # include: a worker started with `-A ...app:celery_app` must import the task module, or it
    # receives jobs it has no handler for
    app = Celery("saqr", broker=broker_url(broker), include=["nawa_core.jobs.tasks"])
    app.conf.update(
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        task_acks_late=True,                 # a worker that dies mid-run gives the task back
        worker_prefetch_multiplier=1,        # one long job at a time, not a pile of them
        task_track_started=True,
        broker_connection_retry_on_startup=True,
        task_always_eager=eager,
        task_eager_propagates=True,
    )
    return app


celery_app = make_app()
