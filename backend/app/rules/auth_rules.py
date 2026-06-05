import datetime
from sqlalchemy.orm import Session
from sqlalchemy import and_, func
from backend.app.models import Log, Alert

class AuthAnomalyRules:
    @staticmethod
    def detect_failed_logins(db: Session, current_log: Log) -> None:
        """Rule 1: Detect 5 failed login attempts within 2 minutes from the same source IP."""
        window_start = current_log.timestamp - datetime.timedelta(minutes=2)
        
        # Query failed attempts from this IP in the 2-minute window
        attempts = db.query(Log).filter(
            Log.source_ip == current_log.source_ip,
            Log.action == "login_attempt",
            Log.status == "failed",
            Log.timestamp.between(window_start, current_log.timestamp)
        ).all()

        if len(attempts) >= 5:
            # Check if alert already exists for this IP and timeframe (avoid duplication)
            existing_alert = db.query(Alert).filter(
                Alert.source_ip == current_log.source_ip,
                Alert.rule_name == "Failed Login Detection",
                Alert.created_at >= window_start
            ).first()

            if not existing_alert:
                # Get unique usernames attempted
                usernames = list(set([a.username for a in attempts if a.username]))
                
                alert = Alert(
                    title=f"Authentication Anomaly: Multiple Failed Logins from {current_log.source_ip}",
                    description=(
                        f"Detected {len(attempts)} failed login attempts from source IP {current_log.source_ip} "
                        f"within a 2-minute window. Targeted usernames: {', '.join(usernames)}."
                    ),
                    rule_name="Failed Login Detection",
                    source_ip=current_log.source_ip,
                    username=current_log.username or (usernames[0] if usernames else None),
                    severity="Medium",
                    count=len(attempts),
                    mitre_id="T1110",
                    mitre_tactic="Credential Access",
                    details={
                        "failure_count": len(attempts),
                        "targeted_usernames": usernames,
                        "window_minutes": 2
                    },
                    created_at=current_log.timestamp
                )
                db.add(alert)
                db.commit()
                print(f"[Rule Engine] Failed Login alert generated for IP {current_log.source_ip}")

    @staticmethod
    def detect_brute_force(db: Session, current_log: Log) -> None:
        """Rule 2: Detect 100 login attempts for same account/IP within 10 minutes."""
        window_start = current_log.timestamp - datetime.timedelta(minutes=10)

        # 1. Account-focused Brute Force
        if current_log.username:
            account_attempts = db.query(Log).filter(
                Log.username == current_log.username,
                Log.action == "login_attempt",
                Log.timestamp.between(window_start, current_log.timestamp)
            ).all()

            if len(account_attempts) >= 100:
                # Check for existing alert for this user in this window
                existing_alert = db.query(Alert).filter(
                    Alert.username == current_log.username,
                    Alert.rule_name == "Brute Force Detection (Account Focused)",
                    Alert.created_at >= window_start
                ).first()

                if not existing_alert:
                    ips = list(set([a.source_ip for a in account_attempts if a.source_ip]))
                    alert = Alert(
                        title=f"Brute Force Attack: High Login Volume on Account '{current_log.username}'",
                        description=(
                            f"Detected {len(account_attempts)} login attempts targeting user '{current_log.username}' "
                            f"within a 10-minute window from {len(ips)} IPs: {', '.join(ips)}."
                        ),
                        rule_name="Brute Force Detection (Account Focused)",
                        source_ip=current_log.source_ip,
                        username=current_log.username,
                        severity="High",
                        count=len(account_attempts),
                        mitre_id="T1110",
                        mitre_tactic="Credential Access",
                        details={
                            "attempt_count": len(account_attempts),
                            "duration_minutes": 10,
                            "source_ips": ips
                        },
                        created_at=current_log.timestamp
                    )
                    db.add(alert)
                    db.commit()
                    print(f"[Rule Engine] Account-focused Brute Force alert generated for User {current_log.username}")

        # 2. IP-focused Brute Force
        ip_attempts = db.query(Log).filter(
            Log.source_ip == current_log.source_ip,
            Log.action == "login_attempt",
            Log.timestamp.between(window_start, current_log.timestamp)
        ).all()

        if len(ip_attempts) >= 100:
            # Check for existing alert for this IP in this window
            existing_alert = db.query(Alert).filter(
                Alert.source_ip == current_log.source_ip,
                Alert.rule_name == "Brute Force Detection (IP Focused)",
                Alert.created_at >= window_start
            ).first()

            if not existing_alert:
                users = list(set([a.username for a in ip_attempts if a.username]))
                alert = Alert(
                    title=f"Brute Force Attack: High Login Volume from Source IP {current_log.source_ip}",
                    description=(
                        f"Detected {len(ip_attempts)} login attempts originating from IP {current_log.source_ip} "
                        f"within a 10-minute window. Targeted accounts: {', '.join(users)}."
                    ),
                    rule_name="Brute Force Detection (IP Focused)",
                    source_ip=current_log.source_ip,
                    username=current_log.username or (users[0] if users else None),
                    severity="High",
                    count=len(ip_attempts),
                    mitre_id="T1110",
                    mitre_tactic="Credential Access",
                    details={
                        "attempt_count": len(ip_attempts),
                        "duration_minutes": 10,
                        "targeted_accounts": users
                    },
                    created_at=current_log.timestamp
                )
                db.add(alert)
                db.commit()
                print(f"[Rule Engine] IP-focused Brute Force alert generated for IP {current_log.source_ip}")
