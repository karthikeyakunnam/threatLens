from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from typing import List, Optional
from uuid import UUID

from backend.app.database import get_db
from backend.app.models import Alert, User, AuditLog
from backend.app.schemas import AlertResponse, AlertUpdate, LogCreate
from backend.app.security import get_current_user, RoleChecker
from backend.app.rules.engine import DetectionEngine

router = APIRouter(prefix="/alerts", tags=["Alerts"])

# Allow Analysts and Admins to view alerts
@router.get("", response_model=List[AlertResponse])
def get_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    source_ip: Optional[str] = None,
    username: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Retrieve security alerts, with optional query filters."""
    query = db.query(Alert)
    if severity:
        query = query.filter(Alert.severity == severity)
    if status:
        query = query.filter(Alert.status == status)
    if source_ip:
        query = query.filter(Alert.source_ip == source_ip)
    if username:
        query = query.filter(Alert.username == username)
        
    return query.order_by(Alert.created_at.desc()).offset(offset).limit(limit).all()

@router.get("/{id}", response_model=AlertResponse)
def get_alert_by_id(
    id: UUID, 
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Fetch details of a specific alert."""
    alert = db.query(Alert).filter(Alert.id == id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert

@router.patch("/{id}", response_model=AlertResponse)
def update_alert_status(
    id: UUID,
    alert_up: AlertUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Modify the investigation status of an alert."""
    alert = db.query(Alert).filter(Alert.id == id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
        
    alert.status = alert_up.status
    db.commit()
    db.refresh(alert)

    # Log action
    audit = AuditLog(
        user_id=current_user.id,
        action=f"Alert {alert.id} status updated to {alert.status}",
        target_table="alerts",
        details={"alert_id": str(alert.id), "status": alert.status}
    )
    db.add(audit)
    db.commit()

    return alert

@router.post("/ingest", status_code=status.HTTP_201_CREATED)
def ingest_logs(
    logs_in: List[LogCreate],
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Ingest a batch of security logs, running them through the SIEM detection engine."""
    ingested_count = 0
    for log_schema in logs_in:
        log_dict = log_schema.model_dump()
        DetectionEngine.ingest_and_evaluate(db, log_dict)
        ingested_count += 1

    # Log action
    audit = AuditLog(
        user_id=current_user.id,
        action=f"Ingested {ingested_count} logs via API endpoint",
        target_table="logs",
        details={"log_count": ingested_count}
    )
    db.add(audit)
    db.commit()

    return {"message": f"Successfully ingested {ingested_count} logs and evaluated security rules"}
