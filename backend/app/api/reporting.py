import io
import csv
import json
import datetime
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse, JSONResponse
from sqlalchemy.orm import Session
from fpdf import FPDF

from backend.app.database import get_db
from backend.app.models import Alert, Incident, ThreatScore, GeoIPData, User
from backend.app.security import get_current_user, RoleChecker

router = APIRouter(prefix="/reports", tags=["Reporting Engine"])

class ProfessionalPDF(FPDF):
    def header(self):
        # Header banner
        self.set_fill_color(22, 28, 45) # Dark SIEM Blue
        self.rect(0, 0, 210, 35, "F")
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 18)
        self.cell(0, 5, "THREATLENS SECURITY ANALYTICS", ln=True, align="L")
        self.set_font("Helvetica", "", 9)
        self.cell(0, 10, "Automated Security Operations Report | CONFIDENTIAL", ln=True, align="L")
        self.ln(15)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f"Page {self.page_no()}/{{nb}} | ThreatLens SOC Compliance Audit", align="C")

@router.get("/generate")
def generate_report(
    format: str = Query("pdf", pattern="^(pdf|csv|json)$"),
    report_type: str = Query("executive", pattern="^(executive|incidents|rankings|geo)$"),
    start_days: int = Query(7, description="Number of past days to run report on"),
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["Admin", "Analyst"]))
):
    """Generate and download executive security reports in PDF, CSV, or JSON format."""
    time_limit = datetime.datetime.utcnow() - datetime.timedelta(days=start_days)
    
    # 1. Fetch Report Data
    alerts = db.query(Alert).filter(Alert.created_at >= time_limit).all()
    incidents = db.query(Incident).filter(Incident.created_at >= time_limit).all()
    scores = db.query(ThreatScore).order_by(ThreatScore.score.desc()).limit(15).all()

    # 2. Return JSON Format
    if format == "json":
        data = {
            "generated_at": datetime.datetime.utcnow().isoformat(),
            "scope_days": start_days,
            "report_type": report_type,
            "metrics": {
                "total_alerts": len(alerts),
                "total_incidents": len(incidents),
                "critical_alerts": sum(1 for a in alerts if a.severity == "Critical"),
                "high_alerts": sum(1 for a in alerts if a.severity == "High")
            },
            "threat_scores": [{"entity": s.entity_value, "type": s.entity_type, "score": s.score, "severity": s.severity} for s in scores],
            "incidents": [{"id": str(i.id), "title": i.title, "status": i.status, "severity": i.severity} for i in incidents]
        }
        return JSONResponse(content=data)

    # 3. Return CSV Format
    elif format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        
        if report_type == "rankings":
            writer.writerow(["Entity Value", "Entity Type", "Threat Score", "Severity Level", "Last Updated"])
            for s in scores:
                writer.writerow([s.entity_value, s.entity_type, s.score, s.severity, s.last_updated])
        elif report_type == "incidents":
            writer.writerow(["Incident ID", "Title", "Status", "Severity", "Created At", "Resolution Notes"])
            for i in incidents:
                writer.writerow([i.id, i.title, i.status, i.severity, i.created_at, i.resolution_notes])
        else:  # default alerts list
            writer.writerow(["Alert ID", "Title", "Rule Name", "Source IP", "Username", "Severity", "Status", "Count", "MITRE ID", "Created At"])
            for a in alerts:
                writer.writerow([a.id, a.title, a.rule_name, a.source_ip, a.username, a.severity, a.status, a.count, a.mitre_id, a.created_at])

        output.seek(0)
        return StreamingResponse(
            io.BytesIO(output.getvalue().encode()), 
            media_type="text/csv", 
            headers={"Content-Disposition": f"attachment; filename=threatlens_{report_type}_report.csv"}
        )

    # 4. Generate Professional PDF
    elif format == "pdf":
        pdf = ProfessionalPDF()
        pdf.alias_nb_pages()
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 14)
        pdf.set_text_color(22, 28, 45)

        # Report Header Info
        pdf.cell(0, 10, f"{report_type.capitalize()} Audit Report", ln=True)
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(50, 50, 50)
        pdf.cell(0, 5, f"Report generated on: {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC", ln=True)
        pdf.cell(0, 5, f"Timeframe covered: Past {start_days} days", ln=True)
        pdf.ln(5)

        # Draw a horizontal line separator
        pdf.line(10, 60, 200, 60)
        pdf.ln(5)

        # Summary Statistics Table
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "1. Executive Summary Indicators", ln=True)
        pdf.set_font("Helvetica", "", 10)
        
        pdf.cell(45, 8, "Indicator Metric", 1, 0, "C")
        pdf.cell(45, 8, "Count Value", 1, 1, "C")
        
        pdf.cell(45, 8, "Total Security Alerts", 1, 0, "L")
        pdf.cell(45, 8, str(len(alerts)), 1, 1, "R")
        
        pdf.cell(45, 8, "Critical/High Severity Alerts", 1, 0, "L")
        critical_high_count = sum(1 for a in alerts if a.severity in ["High", "Critical"])
        pdf.cell(45, 8, str(critical_high_count), 1, 1, "R")
        
        pdf.cell(45, 8, "Total Declared Incidents", 1, 0, "L")
        pdf.cell(45, 8, str(len(incidents)), 1, 1, "R")
        
        pdf.ln(10)

        # Top 5 Threat Sources
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "2. Top 5 Ranked Threat Sources", ln=True)
        pdf.set_font("Helvetica", "", 10)

        pdf.cell(50, 8, "Entity IP / Username", 1, 0, "C")
        pdf.cell(30, 8, "Entity Type", 1, 0, "C")
        pdf.cell(30, 8, "Threat Score", 1, 0, "C")
        pdf.cell(30, 8, "Severity", 1, 1, "C")

        for s in scores[:5]:
            pdf.cell(50, 8, str(s.entity_value), 1, 0, "L")
            pdf.cell(30, 8, str(s.entity_type), 1, 0, "C")
            pdf.cell(30, 8, f"{s.score}/100", 1, 0, "R")
            pdf.cell(30, 8, str(s.severity), 1, 1, "C")

        pdf.ln(10)

        # Recent Incidents List
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "3. Recent Declared Incidents", ln=True)
        pdf.set_font("Helvetica", "", 10)

        if not incidents:
            pdf.cell(0, 8, "No incidents declared in the given timeframe.", ln=True)
        else:
            pdf.cell(60, 8, "Incident Title", 1, 0, "C")
            pdf.cell(30, 8, "Severity", 1, 0, "C")
            pdf.cell(35, 8, "Status", 1, 0, "C")
            pdf.cell(45, 8, "Declared At", 1, 1, "C")
            for i in incidents[:5]:
                pdf.cell(60, 8, i.title[:25], 1, 0, "L")
                pdf.cell(30, 8, i.severity, 1, 0, "C")
                pdf.cell(35, 8, i.status, 1, 0, "C")
                pdf.cell(45, 8, i.created_at.strftime('%Y-%m-%d %H:%M'), 1, 1, "C")

        pdf_bytes = pdf.output()
        return StreamingResponse(
            io.BytesIO(pdf_bytes), 
            media_type="application/pdf", 
            headers={"Content-Disposition": f"attachment; filename=threatlens_{report_type}_report.pdf"}
        )
