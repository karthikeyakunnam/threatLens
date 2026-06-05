import datetime
from sqlalchemy.orm import Session
from backend.app.models import Log, Alert, ThreatScore, ThreatIntelligence
from backend.app.rules.auth_rules import AuthAnomalyRules
from backend.app.rules.travel_rules import TravelAnomalyRules
from backend.app.services.geoip_service import GeoIPService
from backend.app.services.threat_intel import ThreatIntelService
from backend.app.services.ai_analyst import UserRiskScoringService

# Observer Pattern: List of callback functions to call when a new alert is generated
_alert_listeners = []

def register_alert_listener(callback):
    """Register a callback to be notified when a new alert is triggered."""
    _alert_listeners.append(callback)

def notify_alert_listeners(alert: Alert):
    """Notify all registered listeners about the new alert."""
    for listener in _alert_listeners:
        try:
            listener(alert)
        except Exception as e:
            print(f"Error executing alert listener callback: {e}")

class DetectionEngine:
    @classmethod
    def ingest_and_evaluate(cls, db: Session, log_data: dict) -> Log:
        """Ingest a new log, enrich it, run detection rules, update threat scores, and alert listeners."""
        # 1. Create Log Entry
        log = Log(
            timestamp=log_data.get("timestamp", datetime.datetime.utcnow()),
            source_ip=log_data.get("source_ip"),
            username=log_data.get("username"),
            action=log_data.get("action"),
            status=log_data.get("status"),
            raw_log=log_data.get("raw_log", ""),
            user_agent=log_data.get("user_agent", "")
        )
        db.add(log)
        db.commit()
        db.refresh(log)

        # 2. Asynchronously / Synchronously enrich GeoIP data
        GeoIPService.resolve_ip(db, log.source_ip)

        # 3. Synchronously check threat intelligence feeds
        intel = ThreatIntelService.query_intel(db, log.source_ip)

        # 4. Run Detection Rules (Failed Login, Brute Force, Impossible Travel)
        # Note: If a rule triggers, it commits its alert to the DB.
        
        # Rule: Port Scan detection
        if log.action == "port_scan":
            cls._trigger_port_scan_alert(db, log)

        AuthAnomalyRules.detect_failed_logins(db, log)
        AuthAnomalyRules.detect_brute_force(db, log)
        TravelAnomalyRules.detect_impossible_travel(db, log)

        # 5. Check if any new alerts were generated in this transaction and notify
        # (We query for new alerts matching this log's context and trigger the listeners)
        new_alerts = db.query(Alert).filter(
            Alert.created_at == log.timestamp,
            Alert.source_ip == log.source_ip
        ).all()
        for alert in new_alerts:
            notify_alert_listeners(alert)

        # 6. Recalculate Threat Scores for IP and User
        cls._recalculate_ip_threat_score(db, log.source_ip, intel)
        if log.username:
            cls._recalculate_user_threat_score(db, log.username)

        return log

    @staticmethod
    def _trigger_port_scan_alert(db: Session, log: Log) -> None:
        """Trigger alert for immediate Port Scan activities."""
        # Avoid duplicate alerts in 5 mins
        window = log.timestamp - datetime.timedelta(minutes=5)
        existing = db.query(Alert).filter(
            Alert.source_ip == log.source_ip,
            Alert.rule_name == "Port Scan Detection",
            Alert.created_at >= window
        ).first()

        if not existing:
            alert = Alert(
                title=f"Reconnaissance: Port Scan Detected from {log.source_ip}",
                description=f"Host {log.source_ip} triggered rapid connection attempts to multiple closed ports.",
                rule_name="Port Scan Detection",
                source_ip=log.source_ip,
                username=None,
                severity="High",
                count=1,
                mitre_id="T1046",
                mitre_tactic="Discovery",
                details={"ports_scanned": [80, 443, 22, 21, 3389, 8080]},
                created_at=log.timestamp
            )
            db.add(alert)
            db.commit()
            print(f"[Rule Engine] Port Scan alert generated for IP {log.source_ip}")

    @staticmethod
    def _recalculate_ip_threat_score(db: Session, ip: str, intel: ThreatIntelligence) -> None:
        """Calculate and store IP Risk Score (0-100) based on alerts and reputation feeds."""
        score = 0
        
        # 1. Fetch active alerts for this IP in the past 24 hours
        cutoff = datetime.datetime.utcnow() - datetime.timedelta(hours=24)
        alerts = db.query(Alert).filter(
            Alert.source_ip == ip,
            Alert.created_at >= cutoff
        ).all()

        # Alert weights
        # Failed Login = 20, Brute Force = 50, Port Scan = 40, Geo Anomaly = 25
        for alert in alerts:
            if "Failed Login" in alert.rule_name:
                score += 20
            elif "Brute Force" in alert.rule_name:
                score += 50
            elif "Port Scan" in alert.rule_name:
                score += 40
            elif "Impossible Travel" in alert.rule_name:
                score += 25

        # 2. Add Threat Intel factor: Threat Intel match = 40
        if intel and intel.risk_score > 0:
            score += 40

        # Cap score at 100
        score = min(score, 100)

        # Map to severity
        severity = "Low"
        if score >= 80:
            severity = "Critical"
        elif score >= 60:
            severity = "High"
        elif score >= 30:
            severity = "Medium"

        # Update or create ThreatScore record
        threat_rec = db.query(ThreatScore).filter(
            ThreatScore.entity_type == "IP",
            ThreatScore.entity_value == ip
        ).first()

        if threat_rec:
            threat_rec.score = score
            threat_rec.severity = severity
            threat_rec.last_updated = datetime.datetime.utcnow()
        else:
            threat_rec = ThreatScore(
                entity_type="IP",
                entity_value=ip,
                score=score,
                severity=severity
            )
            db.add(threat_rec)

        db.commit()

    @staticmethod
    def _recalculate_user_threat_score(db: Session, username: str) -> None:
        """Calculate and store User Risk Score (0-100) using UserRiskScoringService."""
        score = UserRiskScoringService.calculate_user_risk(db, username)
        
        severity = "Low"
        if score >= 80:
            severity = "Critical"
        elif score >= 60:
            severity = "High"
        elif score >= 30:
            severity = "Medium"

        threat_rec = db.query(ThreatScore).filter(
            ThreatScore.entity_type == "User",
            ThreatScore.entity_value == username
        ).first()

        if threat_rec:
            threat_rec.score = score
            threat_rec.severity = severity
            threat_rec.last_updated = datetime.datetime.utcnow()
        else:
            threat_rec = ThreatScore(
                entity_type="User",
                entity_value=username,
                score=score,
                severity=severity
            )
            db.add(threat_rec)

        db.commit()
