from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
import sqlite3
import json
import os
import tempfile
import zipfile

from krynthis.engine.orchestrator import scan_project
from krynthis.reports.html_report import to_html

app = FastAPI()

@app.get("/", response_class=HTMLResponse)
async def homepage():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Krynthis - Cryptographic Discovery</title>
        <style>
            body {
                margin: 0; padding: 0;
                background-color: #050505; /* Very dark background */
                color: #e2e8f0;
                font-family: 'Segoe UI', system-ui, sans-serif;
                display: flex; flex-direction: column;
                align-items: center; justify-content: center;
                min-height: 100vh;
                overflow: hidden;
            }
            canvas {
                position: fixed; top: 0; left: 0; width: 100vw; height: 100vh; z-index: -1;
            }
            h1 { font-size: 4rem; color: #38bdf8; margin: 0 0 10px 0; font-weight: 800; letter-spacing: -2px; text-shadow: 0 0 20px rgba(56, 189, 248, 0.4); }
            p.subtitle { font-size: 1.5rem; color: #64748b; margin: 0 0 40px 0; }
            .card {
                background: rgba(15, 23, 42, 0.75);
                border: 1px solid #1e293b;
                border-radius: 12px;
                padding: 40px; width: 600px;
                text-align: center;
                box-shadow: 0 10px 40px rgba(0,0,0,0.7);
                backdrop-filter: blur(12px);
                z-index: 10;
            }
            .card p { color: #94a3b8; font-size: 1.1rem; line-height: 1.6; margin-bottom: 30px; }
            .checks { display: flex; justify-content: center; gap: 20px; margin-bottom: 30px; font-size: 0.9rem; font-weight: bold; color: #38bdf8; }
            
            .upload-container {
                display: flex;
                flex-direction: column;
                gap: 15px;
                margin-bottom: 25px;
            }
            .dropzone {
                display: block;
                border: 2px dashed #334155; 
                border-radius: 8px; 
                padding: 25px 20px;
                color: #64748b; 
                cursor: pointer; 
                transition: 0.2s;
                background: rgba(2, 6, 23, 0.6);
            }
            .dropzone:hover { border-color: #38bdf8; background: rgba(56,189,248,0.05); color: #bae6fd; }
            input[type="file"] { display: none; }
            
            button {
                background: #38bdf8; color: #0f172a; border: none;
                padding: 15px; width: 100%; border-radius: 6px;
                font-size: 1.1rem; font-weight: 700; cursor: pointer; transition: 0.2s;
                box-shadow: 0 0 15px rgba(56, 189, 248, 0.3);
            }
            button:hover { background: #7dd3fc; }
            button:disabled { opacity: 0.5; cursor: not-allowed; box-shadow: none; }
            #status { margin-top: 20px; font-size: 0.95rem; color: #38bdf8; display: none; }
        </style>
    </head>
    <body>
        <canvas id="matrix"></canvas>
        
        <h1>Krynthis</h1>
        <p class="subtitle">Cryptographic Discovery for the Post-Quantum Era</p>

        <div class="card">
            <p>Upload a codebase archive (.zip) to instantly map your cryptographic assets, identify quantum-vulnerable algorithms (RSA, MD5, SHA-1), and generate a compliance-ready report.</p>
            
            <div class="checks">
                <span>✔ ZERO EXECUTION</span>
                <span>✔ SECRET REDACTION</span>
                <span>✔ READ-ONLY</span>
            </div>

            <div class="upload-container">
                <label for="file-upload" class="dropzone" id="dropzone">
                    Choose file (or drag and drop)
                </label>
                <input id="file-upload" type="file" accept=".zip" />

                <button id="run-btn" onclick="runScan()">Run Cryptographic Scan</button>
            </div>
            
            <div id="status">Scanning... This may take up to 30 seconds.</div>
        </div>

        <script>
            // Matrix Rain Effect - Dimmed Dark Blue
            const canvas = document.getElementById('matrix');
            const ctx = canvas.getContext('2d');
            canvas.width = window.innerWidth;
            canvas.height = window.innerHeight;
            const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@#$%^&*';
            const fontSize = 16;
            const columns = canvas.width / fontSize;
            const drops = [];
            for (let x = 0; x < columns; x++) drops[x] = 1;

            function drawMatrix() {
                // Fade effect (darker)
                ctx.fillStyle = 'rgba(5, 5, 5, 0.08)';
                ctx.fillRect(0, 0, canvas.width, canvas.height);
                
                // Dimmed blue text
                ctx.fillStyle = 'rgba(56, 189, 248, 0.3)'; 
                ctx.font = fontSize + 'px monospace';
                
                for (let i = 0; i < drops.length; i++) {
                    const text = letters.charAt(Math.floor(Math.random() * letters.length));
                    ctx.fillText(text, i * fontSize, drops[i] * fontSize);
                    if (drops[i] * fontSize > canvas.height && Math.random() > 0.975) drops[i] = 0;
                    drops[i]++;
                }
            }
            setInterval(drawMatrix, 40);

            // File Upload UI
            const fileInput = document.getElementById('file-upload');
            const dropzone = document.getElementById('dropzone');
            
            fileInput.addEventListener('change', () => {
                if (fileInput.files.length > 0) {
                    dropzone.innerHTML = 'Selected: <strong>' + fileInput.files[0].name + '</strong>';
                    dropzone.style.borderColor = '#38bdf8';
                    dropzone.style.color = '#bae6fd';
                }
            });

            // Scan Logic
            async function runScan() {
                if (!fileInput.files.length) { alert("Please select a .zip file first."); return; }
                
                const btn = document.getElementById('run-btn');
                const status = document.getElementById('status');
                btn.disabled = true;
                status.style.display = 'block';

                const formData = new FormData();
                formData.append('file', fileInput.files[0]);

                try {
                    const res = await fetch('/api/scan-upload', {
                        method: 'POST',
                        body: formData
                    });
                    
                    if (!res.ok) { throw new Error("Server error: " + res.status); }
                    
                    const html = await res.text();
                    const w = window.open('', '_blank');
                    w.document.open();
                    w.document.write(html);
                    w.document.close();
                    
                    status.innerHTML = 'Scan complete! Report opened in new tab.';
                    status.style.color = '#22c55e';
                } catch (e) {
                    status.innerHTML = 'Error: ' + e.message;
                    status.style.color = '#ef4444';
                } finally {
                    btn.disabled = false;
                }
            }
        </script>
    </body>
    </html>
    """


@app.post("/api/scan-upload", response_class=HTMLResponse)
async def scan_upload(request: Request):
    form = await request.form()
    file = form.get("file")
    
    if not file:
        return HTMLResponse("<h1>No file uploaded.</h1>", status_code=400)
    
    temp_dir = tempfile.mkdtemp()
    file_path = os.path.join(temp_dir, file.filename)
    
    with open(file_path, "wb") as buffer:
        buffer.write(await file.read())
        
    extract_dir = os.path.join(temp_dir, "extracted")
    try:
        with zipfile.ZipFile(file_path, 'r') as zip_ref:
            zip_ref.extractall(extract_dir)
    except Exception as e:
        return HTMLResponse(f"<h1>Error extracting file: {str(e)}</h1>", status_code=400)
        
    result = scan_project(extract_dir)
    return to_html(result)


@app.post("/api/consent")
async def save_consent(request: Request):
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
