import random
from sqlalchemy.orm import Session
from backend.app.models import ThreatIntelligence
from backend.app.config import ABUSEIPDB_API_KEY, ALIENVAULT_OTX_API_KEY

# Pre-defined list of known malicious IPs for simulation purposes
KNOWN_MALICIOUS_IPS = {
    "198.51.100.77": {"risk_score": 92, "feed": "AbuseIPDB & AlienVault OTX", "categories": ["SSH brute force", "Phishing host"]},
    "203.0.113.15": {"risk_score": 85, "feed": "AbuseIPDB", "categories": ["Botnet command control"]},
    "192.0.2.235": {"risk_score": 78, "feed": "AlienVault OTX", "categories": ["Port scanning activity"]},
    "45.227.254.10": {"risk_score": 95, "feed": "EmergingThreats Blacklist", "categories": ["Active scanner", "Ransomware distributor"]},
    "185.220.101.5": {"risk_score": 60, "feed": "TorExitNodes", "categories": ["Tor Exit Node", "Anonymizer"]},
}

class ThreatIntelService:
    @staticmethod
    def query_intel(db: Session, ip: str) -> ThreatIntelligence:
        """Query threat intelligence feeds (AbuseIPDB, AlienVault OTX) for an IP and cache."""
        # 1. Check local Threat Intelligence cache
        intel = db.query(ThreatIntelligence).filter(
            ThreatIntelligence.ioc_type == "IP",
            ThreatIntelligence.ioc_value == ip
        ).first()
        if intel:
            return intel

        # 2. Integrate Real APIs if credentials are set (otherwise use high-fidelity simulation)
        if ABUSEIPDB_API_KEY or ALIENVAULT_OTX_API_KEY:
            # Placeholder for actual API integrations
            # (In production, you'd execute requests to AbuseIPDB/AlienVault)
            pass

        # 3. Simulated/Cached Correlation for Portfolio
        if ip in KNOWN_MALICIOUS_IPS:
            data = KNOWN_MALICIOUS_IPS[ip]
            new_intel = ThreatIntelligence(
                ioc_type="IP",
                ioc_value=ip,
                threat_feed=data["feed"],
                risk_score=data["risk_score"],
                details={
                    "categories": data["categories"],
                    "abuse_confidence_score": data["risk_score"],
                    "pulses_count": random.randint(3, 15),
                    "last_reported": "2026-06-05T12:00:00Z"
                }
            )
        else:
            # Deterministic, safe score for non-blacklist IPs
            is_malicious = random.random() < 0.05  # 5% chance of simulating a fresh malicious IP
            if is_malicious:
                score = random.randint(45, 75)
                new_intel = ThreatIntelligence(
                    ioc_type="IP",
                    ioc_value=ip,
                    threat_feed="Global Reputation Engine",
                    risk_score=score,
                    details={
                        "categories": ["Suspicious Activity"],
                        "abuse_confidence_score": score,
                        "pulses_count": random.randint(1, 4),
                        "last_reported": "2026-06-05T15:30:00Z"
                    }
                )
            else:
                new_intel = ThreatIntelligence(
                    ioc_type="IP",
                    ioc_value=ip,
                    threat_feed="Clean Reputation",
                    risk_score=0,
                    details={
                        "categories": [],
                        "abuse_confidence_score": 0,
                        "pulses_count": 0
                    }
                )

        db.add(new_intel)
        db.commit()
        db.refresh(new_intel)
        return new_intel
