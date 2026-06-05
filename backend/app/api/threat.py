from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Optional
from uuid import UUID

from backend.app.database import get_db
from backend.app.models import ThreatScore, ThreatIntelligence, Alert, User, AuditLog
from backend.app.schemas import ThreatScoreResponse, IOCResponse, IOCCreate
from backend.app.security import get_current_user, RoleChecker
from backend.app.services.ai_analyst import AIAnalystService, UserRiskScoringService

router = APIRouter(prefix="/threats", tags=["Threat Intelligence"])

@router.get("/scores", response_model=List[ThreatScoreResponse])
def get_threat_scores(
    entity_type: Optional[str] = None,
    min_score: int = 0,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Retrieve tracked risk scores for IP addresses and users, ordered by threat severity."""
    query = db.query(ThreatScore).filter(ThreatScore.score >= min_score)
    if entity_type:
        query = query.filter(ThreatScore.entity_type == entity_type)
    return query.order_by(ThreatScore.score.desc()).all()

@router.get("/scores/ip/{ip}/explain", tags=["AI Analyst"])
def explain_ip_threat(
    ip: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Query the AI Security Analyst to break down why an IP is suspicious and map to MITRE ATT&CK."""
    score_rec = db.query(ThreatScore).filter(
        ThreatScore.entity_type == "IP",
        ThreatScore.entity_value == ip
    ).first()

    if not score_rec:
        raise HTTPException(
            status_code=404, 
            detail=f"Threat score records for IP '{ip}' do not exist."
        )

    # Gather related alerts
    alerts = db.query(Alert).filter(Alert.source_ip == ip).all()

    explanation = AIAnalystService.explain_threat_ip(ip, alerts, score_rec)
    return {"ip": ip, "explanation": explanation}

@router.get("/user-risk/{username}")
def get_user_risk_score(
    username: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Dynamically compute and return risk telemetry details for a target username."""
    score = UserRiskScoringService.calculate_user_risk(db, username)
    
    # Get associated alerts for reference
    alerts = db.query(Alert).filter(Alert.username == username).all()
    
    severity = "Low"
    if score >= 80:
        severity = "Critical"
    elif score >= 60:
        severity = "High"
    elif score >= 30:
        severity = "Medium"

    return {
        "username": username,
        "risk_score": score,
        "severity": severity,
        "linked_alerts_count": len(alerts)
    }

# --- IOC MANAGEMENT ENDPOINTS ---

@router.get("/iocs", response_model=List[IOCResponse])
def get_iocs(
    ioc_type: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst", "Viewer"]))
):
    """List all blocked indicators of compromise (IP, Domains, URL, Hash)."""
    query = db.query(ThreatIntelligence)
    if ioc_type:
        query = query.filter(ThreatIntelligence.ioc_type == ioc_type)
    return query.order_by(ThreatIntelligence.created_at.desc()).all()

@router.post("/iocs", response_model=IOCResponse, status_code=status.HTTP_201_CREATED)
def add_ioc(
    ioc_in: IOCCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Add a new malicious Indicator of Compromise (IOC) to blocklists."""
    # Check for duplicate
    existing = db.query(ThreatIntelligence).filter(
        ThreatIntelligence.ioc_value == ioc_in.ioc_value
    ).first()
    if existing:
        raise HTTPException(status_code=400, detail="IOC value already exists in Threat Intelligence DB")

    ioc = ThreatIntelligence(
        ioc_type=ioc_in.ioc_type,
        ioc_value=ioc_in.ioc_value,
        threat_feed=ioc_in.threat_feed,
        risk_score=ioc_in.risk_score,
        details=ioc_in.details
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)

    # Log action
    audit = AuditLog(
        user_id=current_user.id,
        action=f"IOC added: {ioc.ioc_type} - {ioc.ioc_value}",
        target_table="threat_intelligence",
        details={"ioc_value": ioc.ioc_value, "ioc_type": ioc.ioc_type}
    )
    db.add(audit)
    db.commit()

    return ioc

@router.delete("/iocs/{id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_ioc(
    id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Remove an indicator of compromise from the active blocklist."""
    ioc = db.query(ThreatIntelligence).filter(ThreatIntelligence.id == id).first()
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC not found")
        
    db.delete(ioc)
    db.commit()

    # Log action
    audit = AuditLog(
        user_id=current_user.id,
        action=f"IOC deleted with UUID {id}",
        target_table="threat_intelligence"
    )
    db.add(audit)
    db.commit()

    return None
