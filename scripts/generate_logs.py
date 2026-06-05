import os
import sys
import time
import datetime
import random
import requests

API_URL = "http://localhost:8000/api/v1/alerts/ingest"

# Pool of mock IP addresses
IPS = [
    # External clean
    "8.8.8.8", "1.1.1.1", "142.250.190.46", 
    # External suspicious/malicious
    "198.51.100.77", "203.0.113.15", "192.0.2.235", "45.227.254.10", "185.220.101.5",
    # Internal
    "192.168.1.10", "192.168.1.50", "10.0.0.5", "172.16.0.22"
]

USERNAMES = ["admin", "root", "john.doe", "sarah.connor", "guest", "developer", "finance_user", "security_engineer"]
ACTIONS = ["login_attempt", "access_resource", "logout", "port_scan"]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
    "Mozilla/5.0 (Hydra Bruteforcer)",
    "Nmap Scripting Engine"
]

def generate_random_log():
    ip = random.choice(IPS)
    user = random.choice(USERNAMES)
    action = random.choice(ACTIONS)
    
    # Port scan logic
    if action == "port_scan":
        return {
            "timestamp": datetime.datetime.utcnow().isoformat(),
            "source_ip": ip,
            "username": None,
            "action": "port_scan",
            "status": "failed",
            "raw_log": f"Firewall blocked connection to ports from source IP {ip}",
            "user_agent": "Nmap"
        }
    
    # Login attempts logic
    elif action == "login_attempt":
        # 40% success rate, 60% failure rate for simulation intensity
        status = "success" if random.random() < 0.4 else "failed"
        raw_log = f"Successful login for user '{user}' from {ip}" if status == "success" else f"Failed SSH authentication for {user} from {ip} port 5110"
        return {
            "timestamp": datetime.datetime.utcnow().isoformat(),
            "source_ip": ip,
            "username": user,
            "action": "login_attempt",
            "status": status,
            "raw_log": raw_log,
            "user_agent": random.choice(USER_AGENTS)
        }
        
    # Standard resource access
    else:
        return {
            "timestamp": datetime.datetime.utcnow().isoformat(),
            "source_ip": ip,
            "username": user,
            "action": "access_resource",
            "status": "success",
            "raw_log": f"User '{user}' requested resource '/api/v1/dashboard/metrics' from host",
            "user_agent": random.choice(USER_AGENTS)
        }

def start_stream(interval_seconds=3):
    print(f"[Log Stream] Starting continuous log ingestion to {API_URL}...")
    print(f"[Log Stream] Event interval: {interval_seconds} seconds. Press Ctrl+C to terminate.")
    
    # First, get a JWT token by logging in as admin to support protected ingestion
    token = None
    try:
        res = requests.post("http://localhost:8000/api/v1/auth/login", data={"username": "admin", "password": "admin123"})
        if res.status_code == 200:
            token = res.json()["access_token"]
            print("[Log Stream] Authenticated successfully as admin.")
        else:
            print("[Log Stream] Admin authentication failed. Running unauthenticated (might fail if API RBAC is active).")
    except Exception as e:
        print(f"[Log Stream] Warning: Could not authenticate to backend. Ingestion might fail. Error: {e}")

    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    while True:
        try:
            log_payload = [generate_random_log()]
            res = requests.post(API_URL, json=log_payload, headers=headers)
            if res.status_code == 201:
                print(f"[Log Stream] Ingested log: IP={log_payload[0]['source_ip']} Action={log_payload[0]['action']} Status={log_payload[0]['status']}")
            else:
                print(f"[Log Stream] Ingestion rejected (Status {res.status_code}): {res.text}")
        except KeyboardInterrupt:
            print("\n[Log Stream] Terminating ingestion stream.")
            break
        except Exception as e:
            print(f"[Log Stream] Connection error: {e}")
            
        time.sleep(interval_seconds)

if __name__ == "__main__":
    # Check interval parameter
    interval = 3
    if len(sys.argv) > 1:
        try:
            interval = float(sys.argv[1])
        except ValueError:
            pass
    start_stream(interval)
