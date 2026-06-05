import pytest
import datetime
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.database import Base
from backend.app.models import Log, Alert, ThreatScore, ThreatIntelligence
from backend.app.rules.auth_rules import AuthAnomalyRules
from backend.app.rules.travel_rules import TravelAnomalyRules
from backend.app.rules.engine import DetectionEngine

# Use sqlite in-memory database for rapid unit testing
SQLALCHEMY_DATABASE_URL = "sqlite:///:memory:"

@pytest.fixture(name="db_session")
def fixture_db_session():
    engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)

def test_failed_login_rule(db_session):
    """Test that 5 failed login attempts within 2 mins from same IP triggers alert."""
    now = datetime.datetime.utcnow()
    
    # Ingest 5 failed login attempts chronologically
    for i in range(5):
        log = Log(
            timestamp=now - datetime.timedelta(seconds=10 * (4 - i)),
            source_ip="192.168.1.100",
            username="admin",
            action="login_attempt",
            status="failed",
            raw_log="Failed SSH password"
        )
        db_session.add(log)
        db_session.commit()
        db_session.refresh(log)
        
        # Run rule check
        AuthAnomalyRules.detect_failed_logins(db_session, log)

    # Check that alert was generated
    alert = db_session.query(Alert).filter(Alert.rule_name == "Failed Login Detection").first()
    assert alert is not None
    assert alert.source_ip == "192.168.1.100"
    assert alert.count == 5
    assert alert.severity == "Medium"

def test_brute_force_rule(db_session):
    """Test that 100 login attempts triggers Brute Force alert."""
    now = datetime.datetime.utcnow()
    
    # Ingest 100 failed attempts chronologically
    for i in range(100):
        log = Log(
            timestamp=now - datetime.timedelta(seconds=2 * (99 - i)),
            source_ip="10.0.0.99",
            username="victim_user",
            action="login_attempt",
            status="failed",
            raw_log="Failed login"
        )
        db_session.add(log)
        db_session.commit()
        db_session.refresh(log)
        
        # Run rule check
        AuthAnomalyRules.detect_brute_force(db_session, log)

    # Check alert
    alert = db_session.query(Alert).filter(Alert.rule_name == "Brute Force Detection (IP Focused)").first()
    assert alert is not None
    assert alert.source_ip == "10.0.0.99"
    assert alert.count == 100
    assert alert.severity == "High"
