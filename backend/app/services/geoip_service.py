import requests
import datetime
from sqlalchemy.orm import Session
from backend.app.models import GeoIPData

# Cache of geolocated private subnets mapping to mock data
PRIVATE_IP_MOCK = {
    "127.": {"country": "Loopback", "city": "Localhost", "region": "Home", "isp": "Local System", "asn": "ASN-0", "lat": 0.0, "lon": 0.0},
    "10.": {"country": "Intranet", "city": "Internal LAN", "region": "Private Subnet", "isp": "Corporate Network", "asn": "ASN-10", "lat": 37.7749, "lon": -122.4194},
    "192.168.": {"country": "Intranet", "city": "Home Router", "region": "Private Subnet", "isp": "Home Network", "asn": "ASN-192", "lat": 40.7128, "lon": -74.0060},
    "172.16.": {"country": "Intranet", "city": "Virtual Network", "region": "Private Subnet", "isp": "Docker Bridge", "asn": "ASN-172", "lat": 34.0522, "lon": -118.2437},
}

class GeoIPService:
    @staticmethod
    def is_private_ip(ip: str) -> bool:
        """Check if IP is in the RFC 1918 range or loopback."""
        for prefix in PRIVATE_IP_MOCK.keys():
            if ip.startswith(prefix):
                return True
        return False

    @staticmethod
    def get_mock_private_ip_data(ip: str) -> dict:
        """Return mock geoip details for private IPs based on prefix."""
        for prefix, data in PRIVATE_IP_MOCK.items():
            if ip.startswith(prefix):
                return data
        return {"country": "Unknown", "city": "Unknown", "region": "Unknown", "isp": "Unknown", "asn": "Unknown", "lat": 0.0, "lon": 0.0}

    @classmethod
    def resolve_ip(cls, db: Session, ip: str) -> GeoIPData:
        """Resolve IP address geo-data, caching results in PostgreSQL database."""
        # 1. Check database cache
        cached_data = db.query(GeoIPData).filter(GeoIPData.ip_address == ip).first()
        if cached_data:
            return cached_data

        # 2. Handle private IP addresses
        if cls.is_private_ip(ip):
            mock_data = cls.get_mock_private_ip_data(ip)
            new_geo = GeoIPData(
                ip_address=ip,
                country=mock_data["country"],
                city=mock_data["city"],
                region=mock_data["region"],
                isp=mock_data["isp"],
                asn=mock_data["asn"],
                latitude=mock_data["lat"],
                longitude=mock_data["lon"]
            )
            db.add(new_geo)
            db.commit()
            db.refresh(new_geo)
            return new_geo

        # 3. Query public free ip-api.com API
        try:
            response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "success":
                    new_geo = GeoIPData(
                        ip_address=ip,
                        country=data.get("country", "Unknown"),
                        city=data.get("city", "Unknown"),
                        region=data.get("regionName", "Unknown"),
                        isp=data.get("isp", "Unknown"),
                        asn=data.get("as", "Unknown"),
                        latitude=data.get("lat", 0.0),
                        longitude=data.get("lon", 0.0)
                    )
                    db.add(new_geo)
                    db.commit()
                    db.refresh(new_geo)
                    return new_geo
        except Exception as e:
            print(f"Error querying GeoIP API for {ip}: {e}")

        # Fallback if request fails
        fallback_geo = GeoIPData(
            ip_address=ip,
            country="External Network",
            city="Remote Location",
            region="Unknown",
            isp="Internet Provider",
            asn="ASN-Unknown",
            latitude=37.0902,  # Center US defaults
            longitude=-95.7129
        )
        db.add(fallback_geo)
        db.commit()
        db.refresh(fallback_geo)
        return fallback_geo
