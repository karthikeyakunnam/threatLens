import datetime
import uuid
from sqlalchemy import (
    Column, 
    String, 
    Integer, 
    Float, 
    DateTime, 
    ForeignKey, 
    Table, 
    Text, 
    JSON
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from backend.app.database import Base

# Many-to-many relationship association table for Incident <-> Alert
incident_alerts = Table(
    "incident_alerts",
    Base.metadata,
    Column("incident_id", UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True),
    Column("alert_id", UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True)
)

class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username = Column(String(50), unique=True, index=True, nullable=False)
    email = Column(String(100), unique=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(20), default="Viewer")  # Admin, Analyst, Viewer
    is_active = Column(Integer, default=1)  # 1 = Active, 0 = Inactive
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    incidents = relationship("Incident", back_populates="analyst")
    audit_logs = relationship("AuditLog", back_populates="user")

class Log(Base):
    __tablename__ = "logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, index=True, nullable=False)
    source_ip = Column(String(45), index=True, nullable=False)
    username = Column(String(50), index=True, nullable=True)
    action = Column(String(100), nullable=False)  # login_attempt, port_scan, access_resource, logout
    status = Column(String(20), index=True, nullable=False)  # success, failed
    raw_log = Column(Text, nullable=True)
    user_agent = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class GeoIPData(Base):
    __tablename__ = "geoip_data"

    ip_address = Column(String(45), primary_key=True)
    country = Column(String(100), nullable=True)
    city = Column(String(100), nullable=True)
    region = Column(String(100), nullable=True)
    isp = Column(String(150), nullable=True)
    asn = Column(String(50), nullable=True)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title = Column(String(150), nullable=False)
    description = Column(Text, nullable=True)
    rule_name = Column(String(100), index=True, nullable=False)
    source_ip = Column(String(45), index=True, nullable=True)
    username = Column(String(50), index=True, nullable=True)
    severity = Column(String(20), index=True, nullable=False)  # Low, Medium, High, Critical
    status = Column(String(20), default="New")  # New, Acknowledged, Closed
    count = Column(Integer, default=1)
    mitre_id = Column(String(20), nullable=True)  # MITRE ID, e.g., T1110
    mitre_tactic = Column(String(50), nullable=True)  # MITRE Tactic, e.g., Credential Access
    details = Column(JSON, nullable=True)
    created_at = Column(DateTime, index=True, default=datetime.datetime.utcnow)

    # Relationships
    incidents = relationship("Incident", secondary=incident_alerts, back_populates="alerts")

class ThreatScore(Base):
    __tablename__ = "threat_scores"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entity_type = Column(String(20), index=True, nullable=False)  # IP, User
    entity_value = Column(String(100), index=True, nullable=False)  # e.g. "192.168.1.1" or "john.doe"
    score = Column(Integer, default=0)  # 0 to 100
    severity = Column(String(20), default="Low")  # Low, Medium, High, Critical
    last_updated = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

class ThreatIntelligence(Base):
    __tablename__ = "threat_intelligence"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ioc_type = Column(String(20), index=True, nullable=False)  # IP, Domain, Hash, URL
    ioc_value = Column(String(255), unique=True, index=True, nullable=False)  # IP address or hash value etc
    threat_feed = Column(String(100), default="Local Blacklist")
    risk_score = Column(Integer, default=0)  # 0 to 100
    details = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title = Column(String(150), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(20), index=True, default="Open")  # Open, Investigating, Contained, Resolved
    severity = Column(String(20), nullable=False)  # Low, Medium, High, Critical
    assigned_analyst_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    resolution_notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

    # Relationships
    analyst = relationship("User", back_populates="incidents")
    alerts = relationship("Alert", secondary=incident_alerts, back_populates="incidents")

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(255), nullable=False)
    target_table = Column(String(50), nullable=True)
    details = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # Relationships
    user = relationship("User", back_populates="audit_logs")
