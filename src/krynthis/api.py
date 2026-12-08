from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
import sqlite3
import json

# Import core scanner logic
from krynthis.engine.orchestrator import scan_project
from krynthis.reports.html_report import to_html

app = FastAPI()


class ScanRequest(BaseModel):
    project_path: str


@app.post("/api/scan", response_class=HTMLResponse)
async def run_scan(req: ScanRequest):
    """Runs a scan and returns the HTML report."""
    result = scan_project(req.project_path)
    return to_html(result)


# --- NEW: Consent Endpoint for Training Data Collection ---
@app.post("/api/consent")
async def save_consent(request: Request):
    """Saves the auto-labeled report to the local SQLite database for training."""
    data = await request.json()
    
    if not data.get("consent"):
        return {"status": "ok", "message": "Consent declined."}
    
    # Save the entire auto-labeled report as a JSON string
    conn = sqlite3.connect("training_data.db")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS consented_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT,
            payload TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.execute(
        "INSERT INTO consented_reports (scan_id, payload) VALUES (?, ?)",
        (data.get("scan_id"), json.dumps(data.get("findings")))
    )
    conn.commit()
    conn.close()
    
    return {"status": "ok", "message": "Consent recorded. Thank you!"}
