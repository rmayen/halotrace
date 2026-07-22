from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.dependencies import get_db
from app.models import Alert, AlertType, Severity
from app.schemas import AlertRead

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


@router.get("", response_model=list[AlertRead])
def list_alerts(
    severity: Severity | None = None,
    alert_type: AlertType | None = None,
    source_ip: str | None = Query(default=None, max_length=128),
    search: str | None = Query(default=None, max_length=255),
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=250),
    db: Session = Depends(get_db),
) -> list[Alert]:
    stmt = select(Alert).order_by(Alert.last_seen.desc()).limit(limit)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if alert_type:
        stmt = stmt.where(Alert.alert_type == alert_type)
    if source_ip:
        stmt = stmt.where(Alert.source_ip == source_ip)
    if since:
        stmt = stmt.where(Alert.last_seen >= since)
    if until:
        stmt = stmt.where(Alert.first_seen <= until)
    if search:
        like = f"%{search}%"
        stmt = stmt.where(Alert.explanation.ilike(like) | Alert.source_ip.ilike(like) | Alert.target_hostname.ilike(like))
    return list(db.scalars(stmt).all())


@router.get("/{alert_id}", response_model=AlertRead)
def get_alert(alert_id: int, db: Session = Depends(get_db)) -> Alert:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return alert
