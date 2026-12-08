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


# --- Route: Homepage ---
@app.get("/", response_class=HTMLResponse)
async def homepage():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Krynthis Discover</title>
        <meta charset="utf-8">
        <style>
            body { font-family: 'Segoe UI', sans-serif; max-width: 800px; margin: 3rem auto; padding: 2rem; background: #f9fafb; color: #222; }
            h1 { color: #0f172a; margin-bottom: 0.25rem; }
            .subtitle { color: #64748b; margin-top: 0; }
            .card { background: #fff; padding: 2rem; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.05); margin: 1.5rem 0; }
            code { background: #f1f5f9; padding: 2px 6px; border-radius: 3px; font-family: monospace; font-size: 12px; }
            textarea { width: 100%; padding: 10px; font-family: monospace; border-radius: 4px; border: 1px solid #cbd5e1; min-height: 60px; box-sizing: border-box; }
            button { background: #2563eb; color: white; border: none; padding: 10px 20px; border-radius: 4px; cursor: pointer; font-size: 14px; font-weight: 600; }
            button:hover { background: #1d4ed8; }
            #result { margin-top: 1rem; }
        </style>
    </head>
    <body>
        <h1>Krynthis Discover</h1>
        <p class="subtitle">Cryptographic Discovery &amp; Post-Quantum Readiness Assessment</p>

        <div class="card">
            <h2>Run a Scan</h2>
            <p>Enter the path to a codebase to scan:</p>
            <textarea id="path" placeholder="/home/HasanMalikM/krynthis-app/sample_projects/demo_app"></textarea>
            <br><br>
            <button onclick="runScan()">Run Scan</button>
            <div id="result"></div>
        </div>

        <div class="card">
            <h3>API Endpoints</h3>
            <ul>
                <li><code>POST /api/scan</code> — Run a scan and return HTML report</li>
                <li><code>POST /api/consent</code> — Submit training data consent</li>
            </ul>
        </div>

        <script>
            async function runScan() {
                const path = document.getElementById('path').value.trim();
                if (!path) { alert('Enter a path first'); return; }
                document.getElementById('result').innerHTML = '<p>Scanning... please wait (this may take 10-30 seconds).</p>';
                try {
                    const res = await fetch('/api/scan', {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({project_path: path})
                    });
                    if (!res.ok) {
                        const errText = await res.text();
                        document.getElementById('result').innerHTML = '<p style="color:red;">Scan failed (' + res.status + '): ' + errText.substring(0,200) + '</p>';
                        return;
                    }
                    const html = await res.text();
                    const w = window.open('', '_blank');
                    w.document.open();
                    w.document.write(html);
                    w.document.close();
                    document.getElementById('result').innerHTML = '<p style="color:green;">Scan complete. Report opened in new tab.</p>';
                } catch (e) {
                    document.getElementById('result').innerHTML = '<p style="color:red;">Error: ' + e.message + '</p>';
                }
            }
        </script>
    </body>
    </html>
    """


# --- Route: Run Scan ---
@app.post("/api/scan", response_class=HTMLResponse)
async def run_scan(req: ScanRequest):
    """Runs a scan and returns the HTML report."""
    result = scan_project(req.project_path)
    return to_html(result)


# --- Route: Consent for Training Data ---
@app.post("/api/consent")
async def save_consent(request: Request):
    """Saves the auto-labeled report to the local SQLite database for training."""
    data = await request.json()
    
    if not data.get("consent"):
        return {"status": "ok", "message": "Consent declined."}
    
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
