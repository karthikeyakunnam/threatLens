from pydantic import BaseModel, EmailStr, Field
from typing import List, Optional, Dict, Any
from datetime import datetime
from uuid import UUID

# --- AUTH SCHEMAS ---

class UserBase(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    role: str = Field("Viewer", description="Viewer, Analyst, or Admin")

class UserCreate(UserBase):
    password: str = Field(..., min_length=6)

class UserResponse(UserBase):
    id: UUID
    is_active: int
    created_at: datetime

    class Config:
        from_attributes = True

class UserLogin(BaseModel):
    username: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str
    username: str
    role: str

class TokenData(BaseModel):
    username: Optional[str] = None
    role: Optional[str] = None

# --- LOG SCHEMAS ---

class LogBase(BaseModel):
    timestamp: datetime
    source_ip: str
    username: Optional[str] = None
    action: str
    status: str
    raw_log: Optional[str] = None
    user_agent: Optional[str] = None

class LogCreate(LogBase):
    pass

class LogResponse(LogBase):
    id: int
    created_at: datetime

    class Config:
        from_attributes = True

# --- ALERT SCHEMAS ---

class AlertResponse(BaseModel):
    id: UUID
    title: str
    description: Optional[str] = None
    rule_name: str
    source_ip: Optional[str] = None
    username: Optional[str] = None
    severity: str
    status: str
    count: int
    mitre_id: Optional[str] = None
    mitre_tactic: Optional[str] = None
    details: Optional[Dict[str, Any]] = None
    created_at: datetime

    class Config:
        from_attributes = True

class AlertUpdate(BaseModel):
    status: str = Field(..., pattern="^(New|Acknowledged|Closed)$")

# --- INCIDENT SCHEMAS ---

class IncidentCreate(BaseModel):
    title: str
    description: Optional[str] = None
    severity: str = Field(..., pattern="^(Low|Medium|High|Critical)$")
    alert_ids: List[UUID]

class IncidentUpdate(BaseModel):
    status: Optional[str] = Field(None, pattern="^(Open|Investigating|Contained|Resolved)$")
    severity: Optional[str] = Field(None, pattern="^(Low|Medium|High|Critical)$")
    assigned_analyst_id: Optional[UUID] = None
    resolution_notes: Optional[str] = None

class IncidentResponse(BaseModel):
    id: UUID
    title: str
    description: Optional[str] = None
    status: str
    severity: str
    assigned_analyst_id: Optional[UUID] = None
    resolution_notes: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    alerts: List[AlertResponse] = []

    class Config:
        from_attributes = True

# --- THREAT INTELLIGENCE & SCORE SCHEMAS ---

class ThreatScoreResponse(BaseModel):
    id: UUID
    entity_type: str
    entity_value: str
    score: int
    severity: str
    last_updated: datetime

    class Config:
        from_attributes = True

class IOCCreate(BaseModel):
    ioc_type: str = Field(..., pattern="^(IP|Domain|Hash|URL)$")
    ioc_value: str
    threat_feed: str = Field("Local Blacklist")
    risk_score: int = Field(0, ge=0, le=100)
    details: Optional[Dict[str, Any]] = None

class IOCResponse(IOCCreate):
    id: UUID
    created_at: datetime

    class Config:
        from_attributes = True

# --- GEOIP SCHEMAS ---

class GeoIPResponse(BaseModel):
    ip_address: str
    country: Optional[str] = None
    city: Optional[str] = None
    region: Optional[str] = None
    isp: Optional[str] = None
    asn: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    created_at: datetime

    class Config:
        from_attributes = True

# --- DASHBOARD & METRICS SCHEMAS ---

class DailyThreatSummary(BaseModel):
    summary_date: str
    total_logs: int
    failed_logins: int
    brute_force_attempts: int
    malicious_ips_detected: int
    highest_threat_score_ip: Optional[str]
    highest_threat_score: int
    text_summary: str

class MITRECoverageStat(BaseModel):
    tactic: str
    techniques: List[str]
    alert_count: int
    coverage_percentage: float
