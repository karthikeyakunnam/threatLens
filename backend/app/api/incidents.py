from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Optional
from uuid import UUID

from backend.app.database import get_db
from backend.app.models import Incident, Alert, User, AuditLog
from backend.app.schemas import IncidentCreate, IncidentUpdate, IncidentResponse
from backend.app.security import get_current_user, RoleChecker
from backend.app.services.ai_analyst import AIAnalystService

router = APIRouter(prefix="/incidents", tags=["Incidents"])

@router.get("", response_model=List[IncidentResponse])
def get_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Retrieve security incidents, with optional filters."""
    query = db.query(Incident)
    if status:
        query = query.filter(Incident.status == status)
    if severity:
        query = query.filter(Incident.severity == severity)
    return query.order_by(Incident.created_at.desc()).all()

@router.post("", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
def create_incident(
    incident_in: IncidentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Declare a new security incident and bind associated alerts."""
    # Find matching alerts
    alerts = db.query(Alert).filter(Alert.id.in_(incident_in.alert_ids)).all()
    if not alerts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Must provide valid, existing Alert IDs to declare an incident"
        )

    # Save incident
    incident = Incident(
        title=incident_in.title,
        description=incident_in.description,
        status="Open",
        severity=incident_in.severity,
        assigned_analyst_id=current_user.id,
        alerts=alerts
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    # Log action
    audit = AuditLog(
        user_id=current_user.id,
        action=f"Created incident: {incident.title} (Severity: {incident.severity})",
        target_table="incidents",
        details={"incident_id": str(incident.id), "alert_count": len(alerts)}
    )
    db.add(audit)
    db.commit()

    return incident

@router.get("/{id}", response_model=IncidentResponse)
def get_incident_by_id(
    id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Fetch detail of a specific incident, including associated alerts."""
    incident = db.query(Incident).filter(Incident.id == id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident

@router.patch("/{id}", response_model=IncidentResponse)
def update_incident(
    id: UUID,
    incident_up: IncidentUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Modify details of an active incident (e.g. status, analyst assignee, or resolution notes)."""
    incident = db.query(Incident).filter(Incident.id == id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    update_data = incident_up.model_dump(exclude_unset=True)
    for field, val in update_data.items():
        setattr(incident, field, val)

    db.commit()
    db.refresh(incident)

    # Log action
    audit = AuditLog(
        user_id=current_user.id,
        action=f"Incident {incident.id} updated details",
        target_table="incidents",
        details=update_data
    )
    db.add(audit)
    db.commit()

    return incident

@router.get("/{id}/ai-summary", tags=["AI Analyst"])
def get_incident_ai_summary(
    id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Retrieve an AI-generated investigation summary for the incident write-up."""
    incident = db.query(Incident).filter(Incident.id == id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    writeup = AIAnalystService.generate_investigation_summary(incident)
    return {"incident_id": id, "ai_summary": writeup}
