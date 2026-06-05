import math
import datetime
from sqlalchemy.orm import Session
from backend.app.models import Log, Alert
from backend.app.services.geoip_service import GeoIPService

class TravelAnomalyRules:
    @staticmethod
    def haversine(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        """Calculate the great circle distance between two points in kilometers."""
        # Convert decimal degrees to radians
        lat1, lon1, lat2, lon2 = map(math.radians, [lat1, lon1, lat2, lon2])

        # Haversine formula
        dlat = lat2 - lat1
        dlon = lon2 - lon1
        a = math.sin(dlat/2)**2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon/2)**2
        c = 2 * math.asin(math.sqrt(a))
        r = 6371  # Radius of earth in kilometers
        return c * r

    @classmethod
    def detect_impossible_travel(cls, db: Session, current_log: Log) -> None:
        """Rule 3: Detect if the same user logs in from two distant locations too quickly."""
        if not current_log.username or current_log.action != "login_attempt" or current_log.status != "success":
            return

        # Find the previous successful login log for this user
        previous_log = db.query(Log).filter(
            Log.username == current_log.username,
            Log.action == "login_attempt",
            Log.status == "success",
            Log.id < current_log.id
        ).order_by(Log.id.desc()).first()

        if not previous_log:
            return

        # If logins are from the same IP, travel is zero
        if previous_log.source_ip == current_log.source_ip:
            return

        # Resolve GeoIP coordinates for both IPs
        geo_current = GeoIPService.resolve_ip(db, current_log.source_ip)
        geo_prev = GeoIPService.resolve_ip(db, previous_log.source_ip)

        if not geo_current or not geo_prev:
            return

        # Skip if missing coordinates or if either is (0.0, 0.0) from loopback/unknowns
        if (geo_current.latitude == 0.0 and geo_current.longitude == 0.0) or \
           (geo_prev.latitude == 0.0 and geo_prev.longitude == 0.0):
            return

        # Calculate time delta in hours
        time_delta = current_log.timestamp - previous_log.timestamp
        time_diff_hours = time_delta.total_seconds() / 3600.0

        # Max threshold for checking (e.g. within 24 hours)
        if time_diff_hours <= 0 or time_diff_hours > 24:
            return

        # Calculate distance in km
        distance_km = cls.haversine(
            geo_prev.latitude, geo_prev.longitude,
            geo_current.latitude, geo_current.longitude
        )

        # Skip short distances
        if distance_km < 100:
            return

        # Calculate required speed
        speed_kmh = distance_km / time_diff_hours

        # If speed exceeds commercial jet travel (approx 1000 km/h)
        if speed_kmh > 1000:
            # Check for existing impossible travel alert in this timeframe
            existing_alert = db.query(Alert).filter(
                Alert.username == current_log.username,
                Alert.rule_name == "Impossible Travel Detection",
                Alert.created_at >= previous_log.timestamp
            ).first()

            if not existing_alert:
                alert = Alert(
                    title=f"Impossible Travel: Account '{current_log.username}' Login Anomaly",
                    description=(
                        f"User '{current_log.username}' logged in from two distant locations "
                        f"({geo_prev.city}, {geo_prev.country} vs {geo_current.city}, {geo_current.country}) "
                        f"separated by {distance_km:.1f} km within {time_delta.total_seconds()/60:.1f} minutes. "
                        f"Required travel speed: {speed_kmh:.1f} km/h."
                    ),
                    rule_name="Impossible Travel Detection",
                    source_ip=current_log.source_ip,
                    username=current_log.username,
                    severity="High",
                    count=1,
                    mitre_id="T1078",
                    mitre_tactic="Initial Access / Suspicious Authentication",
                    details={
                        "previous_ip": previous_log.source_ip,
                        "previous_location": f"{geo_prev.city}, {geo_prev.country}",
                        "current_ip": current_log.source_ip,
                        "current_location": f"{geo_current.city}, {geo_current.country}",
                        "distance_km": distance_km,
                        "time_difference_minutes": time_delta.total_seconds() / 60,
                        "required_speed_kmh": speed_kmh
                    },
                    created_at=current_log.timestamp
                )
                db.add(alert)
                db.commit()
                print(f"[Rule Engine] Impossible Travel alert generated for user {current_log.username}")
