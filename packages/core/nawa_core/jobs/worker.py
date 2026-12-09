"""The worker entry point.

    NAWA_REDIS_URL=redis://127.0.0.1:6379/0 \
        python3 -m celery -A nawa_core.jobs.app:celery_app worker --loglevel=info --concurrency=1

`--concurrency=1` on purpose: a run is heavy, and this machine has one CPU. The task acks late, so a
worker that dies mid-run hands the task back instead of losing it.
"""
from __future__ import annotations

from .app import celery_app  # re-exported so `-A nawa_core.jobs.worker:celery_app` also works

__all__ = ["celery_app"]
