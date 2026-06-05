import os
import json
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.orm import Session
from typing import List

from backend.app.config import PROJECT_NAME, VERSION, API_V1_STR
from backend.app.database import get_db, create_database_if_not_exists
from backend.app.models import Alert
from backend.app.rules.engine import register_alert_listener
from backend.app.api import auth, alerts, incidents, threat, geoip, reporting

# Ensure DB is created on startup
create_database_if_not_exists()

app = FastAPI(
    title=PROJECT_NAME,
    version=VERSION,
    description="Enterprise Portfolio-Grade Security Analytics and SIEM Platform Backend"
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # For portfolios, open access is easiest
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- WebSocket Manager ---
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        print(f"[WebSocket] Client connected. Active: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
        print(f"[WebSocket] Client disconnected. Active: {len(self.active_connections)}")

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_text(json.dumps(message))
            except Exception as e:
                # If sending fails, connection may be stale; ignore and clean up in disconnect
                print(f"[WebSocket] Error sending message: {e}")

manager = ConnectionManager()

# Define callback function for Alert notifications
def broadcast_alert_to_websockets(alert: Alert):
    """Receive callback from detection engine and push event to WebSockets."""
    import asyncio
    # Construct serialized alert payload
    alert_payload = {
        "event": "new_alert",
        "id": str(alert.id),
        "title": alert.title,
        "description": alert.description,
        "rule_name": alert.rule_name,
        "source_ip": alert.source_ip,
        "username": alert.username,
        "severity": alert.severity,
        "status": alert.status,
        "count": alert.count,
        "mitre_id": alert.mitre_id,
        "mitre_tactic": alert.mitre_tactic,
        "created_at": alert.created_at.isoformat()
    }
    
    # Broadcast asynchronously using current event loop
    loop = asyncio.get_event_loop()
    if loop.is_running():
        loop.create_task(manager.broadcast(alert_payload))
    else:
        asyncio.run(manager.broadcast(alert_payload))

# Register WebSockets broadcaster with Detection Engine
register_alert_listener(broadcast_alert_to_websockets)

# --- WebSocket Endpoint ---
@app.websocket("/ws/alerts")
async def websocket_alerts_endpoint(websocket: WebSocket):
    """WebSocket endpoint for SOC dashboard real-time alert streams."""
    await manager.connect(websocket)
    try:
        while True:
            # Maintain connection alive
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

# --- Include Routers ---
app.include_router(auth.router, prefix=API_V1_STR)
app.include_router(alerts.router, prefix=API_V1_STR)
app.include_router(incidents.router, prefix=API_V1_STR)
app.include_router(threat.router, prefix=API_V1_STR)
app.include_router(geoip.router, prefix=API_V1_STR)
app.include_router(reporting.router, prefix=API_V1_STR)

# --- Health check ---
@app.get("/health", tags=["Health"])
@app.get(f"{API_V1_STR}/health", tags=["Health"])
def health_check(db: Session = Depends(get_db)):
    """API health checks confirming Database and API operability."""
    try:
        # Check database connection
        db.execute(text("SELECT 1"))
        return {
            "status": "healthy",
            "components": {
                "database": "connected",
                "api": "online"
            }
        }
    except Exception as e:
        return {
            "status": "degraded",
            "components": {
                "database": f"error: {str(e)}",
                "api": "online"
            }
        }

# --- Serve Static UI files ---
# Check if static directory exists, if not create it
static_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend", "static")
if not os.path.exists(static_dir):
    os.makedirs(static_dir)

app.mount("/static", StaticFiles(directory=static_dir), name="static")

# Root redirect to Dashboard
from fastapi.responses import RedirectResponse
@app.get("/", include_in_schema=False)
def root_redirect():
    return RedirectResponse(url="/static/index.html")
