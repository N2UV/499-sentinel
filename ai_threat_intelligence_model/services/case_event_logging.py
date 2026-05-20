from __future__ import annotations

import logging
from typing import Any, Mapping, Optional

logger = logging.getLogger(__name__)


def log_case_event(
    db: Any,
    *,
    threat_id: str,
    event_type: str,
    title: str,
    description: Optional[str] = None,
    actor: Optional[Mapping[str, Any]] = None,
    old_value: Optional[str] = None,
    new_value: Optional[str] = None,
    metadata: Optional[Mapping[str, Any]] = None,
) -> None:
    try:
        db.create_case_event(
            threat_id,
            event_type,
            title,
            description=description,
            actor=actor,
            old_value=old_value,
            new_value=new_value,
            metadata=metadata,
        )
    except Exception as exc:
        logger.warning("case event logging failed for %s: %s", threat_id, exc)
