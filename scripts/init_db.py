import os
import sys
import datetime
import random

# Adjust path to import from backend
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.app.database import engine, SessionLocal, Base
from backend.app.models import User, Log, Alert, ThreatScore, ThreatIntelligence, GeoIPData, Incident
from backend.app.security import get_password_hash
from backend.app.rules.engine import DetectionEngine

def init_db():
    print("[Database Init] Drop tables and recreate schemas...")
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    
    db = SessionLocal()
    try:
        # 1. Create Analysts Accounts
        print("[Database Init] Creating analyst user accounts...")
        admin_pwd = get_password_hash("admin123")
        analyst_pwd = get_password_hash("analyst123")
        viewer_pwd = get_password_hash("viewer123")
        
        admin = User(username="admin", email="admin@threatlens.local", hashed_password=admin_pwd, role="Admin")
        analyst = User(username="analyst", email="analyst@threatlens.local", hashed_password=analyst_pwd, role="Analyst")
        viewer = User(username="viewer", email="viewer@threatlens.local", hashed_password=viewer_pwd, role="Viewer")
        
        db.add_all([admin, analyst, viewer])
        db.commit()

        # 2. Add some initial IOC Blocklist data
        print("[Database Init] Seeding Indicators of Compromise (IOCs)...")
        ioc1 = ThreatIntelligence(ioc_type="IP", ioc_value="198.51.100.77", threat_feed="AbuseIPDB Feed", risk_score=92, details={"categories": ["SSH brute force"]})
        ioc2 = ThreatIntelligence(ioc_type="IP", ioc_value="203.0.113.15", threat_feed="AlienVault OTX", risk_score=85, details={"categories": ["Botnet Command & Control"]})
        ioc3 = ThreatIntelligence(ioc_type="Domain", ioc_value="malicious-phishing-site.ru", threat_feed="Local Blacklist", risk_score=95, details={"categories": ["Phishing"]})
        
        db.add_all([ioc1, ioc2, ioc3])
        db.commit()

        # 3. Seed Security Logs by executing them directly through DetectionEngine
        # This will run the detection rules and create alerts, threat scores, geoip details, etc.
        print("[Database Init] Generating & Ingesting security event logs (Running Detection Engine)...")
        now = datetime.datetime.utcnow()

        # IP 1: 198.51.100.77 -> Failed Logins (Anomalies)
        # 5 failed login attempts in 1 minute
        for i in range(5):
            log_time = now - datetime.timedelta(minutes=60) + datetime.timedelta(seconds=i*10)
            log_data = {
                "timestamp": log_time,
                "source_ip": "198.51.100.77",
                "username": "root",
                "action": "login_attempt",
                "status": "failed",
                "raw_log": f"sshd[{1000+i}]: Failed password for invalid user root from 198.51.100.77 port 49152 ssh2",
                "user_agent": "SSH-2.0-OpenSSH_8.2p1"
            }
            DetectionEngine.ingest_and_evaluate(db, log_data)

        # IP 2: 203.0.113.15 -> Brute Force Attack
        # 102 attempts in 5 minutes targeting 'admin_user'
        for i in range(102):
            log_time = now - datetime.timedelta(minutes=30) + datetime.timedelta(seconds=i*2)
            log_data = {
                "timestamp": log_time,
                "source_ip": "203.0.113.15",
                "username": "admin_user",
                "action": "login_attempt",
                "status": "failed",
                "raw_log": f"sshd[{2000+i}]: Failed password for admin_user from 203.0.113.15",
                "user_agent": "Mozilla/5.0 (Hydra Bruteforcer)"
            }
            DetectionEngine.ingest_and_evaluate(db, log_data)

        # User: sarah.connor -> Impossible Travel
        # India login (lat: 20.59, lon: 78.96)
        # 15 minutes later, USA login (lat: 37.09, lon: -95.71)
        # We simulate this by overriding/mocking GeoIP records first so the engine resolves them
        # Let's seed GeoIPData cache directly so it matches the travel coordinates
        geo_india = GeoIPData(ip_address="1.1.1.1", country="India", city="Mumbai", latitude=19.076, longitude=72.877, isp="Reliance Jio")
        geo_usa = GeoIPData(ip_address="2.2.2.2", country="USA", city="New York", latitude=40.7128, longitude=-74.006, isp="Verizon Wireless")
        db.add_all([geo_india, geo_usa])
        db.commit()

        # Login 1: India
        log_india = {
            "timestamp": now - datetime.timedelta(minutes=20),
            "source_ip": "1.1.1.1",
            "username": "sarah.connor",
            "action": "login_attempt",
            "status": "success",
            "raw_log": "Successful login for sarah.connor from 1.1.1.1 (Mumbai, IN)"
        }
        DetectionEngine.ingest_and_evaluate(db, log_india)

        # Login 2: USA (15 minutes later)
        log_usa = {
            "timestamp": now - datetime.timedelta(minutes=5),
            "source_ip": "2.2.2.2",
            "username": "sarah.connor",
            "action": "login_attempt",
            "status": "success",
            "raw_log": "Successful login for sarah.connor from 2.2.2.2 (New York, US)"
        }
        DetectionEngine.ingest_and_evaluate(db, log_usa)

        # IP 3: 192.0.2.235 -> Port Scan (Reconnaissance)
        log_scan = {
            "timestamp": now - datetime.timedelta(minutes=15),
            "source_ip": "192.0.2.235",
            "username": None,
            "action": "port_scan",
            "status": "failed",
            "raw_log": "Firewall block: TCP port scan from 192.0.2.235 targeting ports: 22, 80, 443"
        }
        DetectionEngine.ingest_and_evaluate(db, log_scan)

        # 4. Declare a Sample Incident
        print("[Database Init] Declaring sample incident ticket...")
        # Bind the Brute force alert to this incident
        brute_alert = db.query(Alert).filter(Alert.rule_name == "Brute Force Detection (IP Focused)").first()
        
        if brute_alert:
            inc = Incident(
                title="Brute Force Campaign Targeting Admin User Accounts",
                description="Aggregated credential stuffing brute force logs coming from reputation-flagged IP 203.0.113.15. System successfully blocked access but host shows ongoing automated guessing.",
                status="Open",
                severity="High",
                assigned_analyst_id=admin.id,
                alerts=[brute_alert]
            )
            db.add(inc)
            db.commit()

        # 5. Generate sample CSV file for users to upload and test Ingestion
        print("[Database Init] Generating sample CSV log file...")
        csv_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "security_logs.csv")
        
        # We write a header and some lines of failed login attempts
        with open(csv_path, "w") as f:
            f.write("timestamp,source_ip,username,action,status,raw_log,user_agent\n")
            # Create logs for IP 45.227.254.10 (Known Malicious IP)
            for i in range(12):
                t = (datetime.datetime.utcnow() - datetime.timedelta(minutes=5) + datetime.timedelta(seconds=i*5)).isoformat()
                f.write(f'{t},45.227.254.10,john.doe,login_attempt,failed,"Failed ssh password for john.doe from 45.227.254.10",Mozilla/5.0\n')
            
            # Create normal logins
            t_ok = datetime.datetime.utcnow().isoformat()
            f.write(f'{t_ok},192.168.1.50,jane.smith,login_attempt,success,"Successful login for jane.smith from local host",Mozilla/5.0\n')
            
        print(f"[Database Init] Sample CSV logs file created at: {csv_path}")
        print("[Database Init] Database initialized successfully! Seeded Admin, Analyst, and Viewer accounts.")

    except Exception as e:
        print(f"[Database Init] Seeding error: {e}")
        db.rollback()
    finally:
        db.close()

if __name__ == "__main__":
    init_db()
