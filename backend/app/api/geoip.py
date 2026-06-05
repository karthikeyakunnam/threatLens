from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import List

from backend.app.database import get_db
from backend.app.models import GeoIPData, Alert, User
from backend.app.schemas import GeoIPResponse
from backend.app.security import get_current_user, RoleChecker
from backend.app.services.geoip_service import GeoIPService

router = APIRouter(prefix="/geoip", tags=["GeoIP Intelligence"])

@router.get("/{ip}", response_model=GeoIPResponse)
def resolve_ip_location(
    ip: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst", "Viewer"]))
):
    """Resolve geolocation metadata for a specific IP address."""
    geo = GeoIPService.resolve_ip(db, ip)
    if not geo:
        raise HTTPException(status_code=400, detail=f"Could not resolve geolocation for IP: {ip}")
    return geo

@router.get("/stats/countries")
def get_alerts_by_country_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst", "Viewer"]))
):
    """Aggregate total triggered alerts grouped by country code/name."""
    # Subquery/Join between Alerts and GeoIPData on source_ip
    stats = db.query(
        GeoIPData.country,
        func.count(Alert.id).label("alert_count")
    ).join(
        Alert, 
        Alert.source_ip == GeoIPData.ip_address
    ).group_by(
        GeoIPData.country
    ).order_by(
        func.count(Alert.id).desc()
    ).all()

    return [{"country": s[0] or "Unknown", "alert_count": s[1]} for s in stats]
