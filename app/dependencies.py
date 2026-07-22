import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import Depends, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db

_ingest_requests: dict[str, deque[float]] = defaultdict(deque)


def rate_limit_ingestion(request: Request, settings: Settings = Depends(get_settings)) -> None:
    client = request.client.host if request.client else "unknown"
    now = time.monotonic()
    bucket = _ingest_requests[client]
    while bucket and now - bucket[0] > 60:
        bucket.popleft()
    if len(bucket) >= settings.ingest_rate_limit:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Ingestion rate limit exceeded.")
    bucket.append(now)


def validate_upload_file(file: UploadFile, settings: Settings) -> None:
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in settings.allowed_upload_extensions:
        raise HTTPException(status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail="Unsupported log file type.")
    if file.content_type and file.content_type not in {"text/plain", "application/octet-stream"}:
        raise HTTPException(status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail="Unsupported upload content type.")

__all__ = ["Session", "get_db", "rate_limit_ingestion", "validate_upload_file"]
