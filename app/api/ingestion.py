from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.dependencies import get_db, rate_limit_ingestion, validate_upload_file
from app.detection.engine import detect_alerts
from app.parsers.auth_log import parse_auth_log_text
from app.schemas import IngestResponse, IngestTextRequest
from app.services.alert_service import create_alerts, store_auth_events
from app.services.incident_service import correlate_alerts

router = APIRouter(prefix="/api/ingest", tags=["ingestion"])


def _process_log_text(log_text: str, db: Session, settings: Settings) -> IngestResponse:
    events, ignored = parse_auth_log_text(log_text)
    store_auth_events(db, events)
    candidates = detect_alerts(events, settings)
    alerts = create_alerts(db, candidates)
    incidents = correlate_alerts(db, alerts)
    db.commit()
    return IngestResponse(
        parsed_events=len(events),
        ignored_lines=ignored,
        alerts_created=len(alerts),
        incidents_updated=len(incidents),
    )


@router.post("/text", response_model=IngestResponse, dependencies=[Depends(rate_limit_ingestion)])
def ingest_text(
    payload: IngestTextRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> IngestResponse:
    if len(payload.log_text.encode("utf-8")) > settings.max_text_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Submitted log text is too large.")
    return _process_log_text(payload.log_text, db, settings)


@router.post("/upload", response_model=IngestResponse, dependencies=[Depends(rate_limit_ingestion)])
async def upload_log(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> IngestResponse:
    validate_upload_file(file, settings)
    content = await file.read(settings.max_upload_bytes + 1)
    if len(content) > settings.max_upload_bytes:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Uploaded log file is too large.")
    try:
        log_text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded log file must be UTF-8 text.") from exc
    return _process_log_text(log_text, db, settings)
