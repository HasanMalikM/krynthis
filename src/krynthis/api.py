from fastapi import FastAPI, Request, UploadFile, File
from fastapi.responses import HTMLResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import sqlite3
import json
import os
import tempfile
import zipfile
import uuid
import shutil
import subprocess

# --- Database path (absolute, so it works regardless of cwd) ---
DB_PATH = "/home/HasanMalikM/krynthis-app/training_data.db"

# --- Security limits ---
MAX_UPLOAD_MB = 50
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
MAX_UNCOMPRESSED_MB = 500
MAX_UNCOMPRESSED_BYTES = MAX_UNCOMPRESSED_MB * 1024 * 1024

# --- Rate limiter ---
limiter = Limiter(key_func=get_remote_address)

app = FastAPI()
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none';"
    )
    return response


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
                background-color: #050505;
                color: #e2e8f0;
                font-family: 'Segoe UI', system-ui, sans-serif;
                display: flex; flex-direction: column;
                align-items: center; 
                min-height: 100vh;
                overflow-y: auto; /* FIXED: Allows scrolling */
                padding-top: 50px;
                padding-bottom: 50px;
                box-sizing: border-box;
            }
            canvas { position: fixed; top: 0; left: 0; width: 100vw; height: 100vh; z-index: -1; }
            h1 { font-size: 4rem; color: #38bdf8; margin: 0 0 10px 0; font-weight: 800; letter-spacing: -2px; text-shadow: 0 0 20px rgba(56, 189, 248, 0.4); }
            p.subtitle { font-size: 1.5rem; color: #64748b; margin: 0 0 40px 0; }
            .card { background: rgba(15, 23, 42, 0.75); border: 1px solid #1e293b; border-radius: 12px; padding: 40px; width: 600px; text-align: center; box-shadow: 0 10px 40px rgba(0,0,0,0.7); backdrop-filter: blur(12px); z-index: 10; }
            .card p { color: #94a3b8; font-size: 1.1rem; line-height: 1.6; margin-bottom: 30px; }
            .checks { display: flex; justify-content: center; gap: 20px; margin-bottom: 30px; font-size: 0.9rem; font-weight: bold; color: #38bdf8; }
            .upload-container { display: flex; flex-direction: column; gap: 15px; margin-bottom: 25px; }
            .dropzone { display: block; border: 2px dashed #334155; border-radius: 8px; padding: 25px 20px; color: #64748b; cursor: pointer; transition: 0.2s; background: rgba(2, 6, 23, 0.6); }
            .dropzone:hover { border-color: #38bdf8; background: rgba(56,189,248,0.05); color: #bae6fd; }
            input[type="file"] { display: none; }
            button { background: #38bdf8; color: #0f172a; border: none; padding: 15px; width: 100%; border-radius: 6px; font-size: 1.1rem; font-weight: 700; cursor: pointer; transition: 0.2s; box-shadow: 0 0 15px rgba(56, 189, 248, 0.3); }
            button:hover { background: #7dd3fc; }
            button:disabled { opacity: 0.5; cursor: not-allowed; box-shadow: none; }
            #status { margin-top: 20px; font-size: 0.95rem; color: #38bdf8; display: none; word-wrap: break-word; }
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
                <label for="file-upload" class="dropzone" id="dropzone">Choose file (or drag and drop)</label>
                <input id="file-upload" type="file" accept=".zip" />
                <button id="run-btn" onclick="runScan()">Run Cryptographic Scan</button>
            </div>
            <div id="status">Scanning... This may take up to 30 seconds.</div>
        </div>
        <script>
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
                ctx.fillStyle = 'rgba(5, 5, 5, 0.08)';
                ctx.fillRect(0, 0, canvas.width, canvas.height);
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
            const fileInput = document.getElementById('file-upload');
            const dropzone = document.getElementById('dropzone');
            fileInput.addEventListener('change', () => {
                if (fileInput.files.length > 0) {
                    const f = fileInput.files[0];
                    const sizeMB = (f.size / (1024*1024)).toFixed(2);
                    dropzone.innerHTML = 'Selected: <strong>' + f.name + '</strong> (' + sizeMB + ' MB)';
                    dropzone.style.borderColor = '#38bdf8';
                    dropzone.style.color = '#bae6fd';
                }
            });
            async function runScan() {
                if (!fileInput.files.length) { alert("Please select a .zip file first."); return; }
                const file = fileInput.files[0];
                if (file.size > 50 * 1024 * 1024) {
                    alert("File is too large. Maximum upload is 50 MB.");
                    return;
                }
                const btn = document.getElementById('run-btn');
                const status = document.getElementById('status');
                btn.disabled = true;
                status.style.display = 'block';
                status.innerHTML = 'Scanning... This may take up to 30 seconds.';
                status.style.color = '#38bdf8';
                const formData = new FormData();
                formData.append('file', file);
                try {
                    const res = await fetch('/api/scan-upload', { method: 'POST', body: formData });
                    if (!res.ok) {
                        const errText = await res.text();
                        throw new Error(errText);
                    }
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
@limiter.limit("5/minute")
async def scan_upload(request: Request, file: UploadFile = File(...)):
    # 1. Reject files over the size limit
    file.file.seek(0, 2)
    size = file.file.tell()
    file.file.seek(0)
    if size > MAX_UPLOAD_BYTES:
        return HTMLResponse(
            f"<h1>Error: File exceeds {MAX_UPLOAD_MB} MB limit.</h1>",
            status_code=413,
        )

    # 2. Generate a safe UUID filename
    temp_dir = tempfile.mkdtemp()
    safe_filename = f"{uuid.uuid4().hex}.zip"
    file_path = os.path.join(temp_dir, safe_filename)

    with open(file_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    extract_dir = os.path.join(temp_dir, "extracted")
    os.makedirs(extract_dir, exist_ok=True)

    # 3. Safe extraction: Zip Slip + Zip Bomb protection
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            total_uncompressed = sum(m.file_size for m in zf.infolist())
            if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                return HTMLResponse(
                    f"<h1>Error: Uncompressed size exceeds {MAX_UNCOMPRESSED_MB} MB limit (Zip Bomb protection).</h1>",
                    status_code=400,
                )

            real_extract_root = os.path.realpath(extract_dir)
            for member in zf.infolist():
                target = os.path.realpath(os.path.join(extract_dir, member.filename))
                if not target.startswith(real_extract_root + os.sep) and target != real_extract_root:
                    return HTMLResponse(
                        f"<h1>Error: Zip Slip detected in '{member.filename}'.</h1>",
                        status_code=400,
                    )
                zf.extract(member, extract_dir)
    except zipfile.BadZipFile:
        return HTMLResponse("<h1>Error: The uploaded file is not a valid .zip archive.</h1>", status_code=400)
    except Exception as e:
        return HTMLResponse(f"<h1>Error extracting file: {str(e)}</h1>", status_code=400)

    # 4. Run scan in ISOLATED subprocess with 30-second timeout
    try:
        # Explicit path to the virtualenv Python to ensure subprocess launches correctly
        python_exe = "/home/HasanMalikM/.virtualenvs/krynthis-env/bin/python"
        
        # Pass PYTHONPATH so the subprocess finds the module
        subprocess_env = os.environ.copy()
        subprocess_env["PYTHONPATH"] = "/home/HasanMalikM/krynthis-app/src"
        
        process = subprocess.run(
            [python_exe, "-m", "krynthis.runner", extract_dir],
            capture_output=True,
            text=True,
            timeout=30,
            env=subprocess_env
        )

        if process.returncode != 0:
            return HTMLResponse(
                f"<h1>Scan Failed:</h1><pre style='color:red; background:#111; padding:20px; border-radius:8px; white-space:pre-wrap;'>{process.stderr}</pre>",
                status_code=500,
            )

        return HTMLResponse(process.stdout)

    except subprocess.TimeoutExpired:
        return HTMLResponse(
            "<h1>Error: Scan timed out (30 seconds). The codebase is too large or complex.</h1>",
            status_code=408,
        )
    except Exception as e:
        return HTMLResponse(f"<h1>Internal Error: {str(e)}</h1>", status_code=500)


@app.post("/api/consent")
@limiter.limit("30/minute")
async def save_consent(request: Request):
    data = await request.json()
    if not data.get("consent"):
        return {"status": "ok", "message": "Consent declined."}
    conn = sqlite3.connect(DB_PATH)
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
