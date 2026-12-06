"""Krynthis Enterprise API (MVP Demo)."""
import shutil
import tempfile
import zipfile
import subprocess
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse
from .engine.orchestrator import scan_project
from .reports.html_report import to_html

# --- Optional import for RAR ---
try:
    import rarfile
    HAS_RARFILE = True
except ImportError:
    HAS_RARFILE = False

try:
    import py7zr
    HAS_PY7ZR = True
except ImportError:
    HAS_PY7ZR = False

app = FastAPI(
    title="Krynthis Enterprise API",
    description="Cryptographic Discovery & Migration Platform",
    version="0.1.0"
)

# --- Beautiful Animated Homepage UI ---
@app.get("/", response_class=HTMLResponse)
def home_page():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <title>Krynthis | Post-Quantum Cryptographic Discovery</title>
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;600;800&display=swap" rel="stylesheet">
        <style>
            * { box-sizing: border-box; }
            body { font-family: 'Inter', sans-serif; margin: 0; padding: 0; background: #050505; color: #f8fafc; overflow-y: auto; overflow-x: hidden; }
            #canvas { position: fixed; top: 0; left: 0; width: 100%; height: 100%; z-index: 0; opacity: 0.15; }
            .container { position: relative; z-index: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: 100vh; padding: 4rem 2rem; padding-bottom: 8rem; }
            @keyframes fadeUp { from { opacity: 0; transform: translateY(20px); } to { opacity: 1; transform: translateY(0); } }
            .anim-1 { animation: fadeUp 0.8s ease-out forwards; opacity: 0; }
            .anim-2 { animation: fadeUp 0.8s ease-out 0.2s forwards; opacity: 0; }
            .anim-3 { animation: fadeUp 0.8s ease-out 0.4s forwards; opacity: 0; }
            h1 { font-size: 5rem; font-weight: 800; margin-bottom: 0; letter-spacing: -0.05em; background: linear-gradient(270deg, #00f2fe, #4facfe, #00f2fe); background-size: 200% 200%; -webkit-background-clip: text; -webkit-text-fill-color: transparent; animation: gradientShift 3s ease infinite; }
            @keyframes gradientShift { 0% { background-position: 0% 50%; } 50% { background-position: 100% 50%; } 100% { background-position: 0% 50%; } }
            h2 { font-size: 1.5rem; font-weight: 300; color: #a1a1aa; margin-top: 10px; margin-bottom: 40px; letter-spacing: 0.05em; text-align: center; }
            .card { background: rgba(20, 20, 25, 0.6); backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px); border: 1px solid rgba(255, 255, 255, 0.1); padding: 3rem; border-radius: 20px; max-width: 600px; width: 100%; box-shadow: 0 30px 60px rgba(0, 0, 0, 0.8), inset 0 1px 0 rgba(255,255,255,0.1); text-align: center; }
            p { color: #a1a1aa; line-height: 1.6; margin-bottom: 2rem; font-size: 1.1rem; }
            .features { display: flex; justify-content: center; gap: 20px; margin-bottom: 2rem; font-size: 0.85rem; color: #e4e4e7; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; flex-wrap: wrap; }
            .features span { color: #10b981; margin-right: 5px; }
            form { display: flex; flex-direction: column; gap: 1rem; }
            input[type="file"] { padding: 1.2rem; border: 2px dashed rgba(255, 255, 255, 0.2); border-radius: 12px; background: rgba(0, 0, 0, 0.4); color: #a1a1aa; cursor: pointer; transition: all 0.3s ease; width: 100%; }
            input[type="file"]:hover { border-color: #4facfe; background: rgba(79, 172, 254, 0.05); }
            button { background: #ffffff; color: #000000; border: none; padding: 1.2rem; border-radius: 12px; font-size: 1.1rem; font-weight: 800; cursor: pointer; transition: all 0.3s ease; box-shadow: 0 0 20px rgba(255, 255, 255, 0.2); }
            button:hover { transform: translateY(-3px) scale(1.02); box-shadow: 0 10px 30px rgba(79, 172, 254, 0.4); background: #4facfe; color: #fff; }
            .footer { margin-top: 2rem; font-size: 0.8rem; color: #52525b; letter-spacing: 0.05em; text-align: center; }
        </style>
    </head>
    <body>
        <canvas id="canvas"></canvas>
        <div class="container">
            <h1 class="anim-1">Krynthis</h1>
            <h2 class="anim-2">Cryptographic Discovery for the Post-Quantum Era</h2>
            <div class="card anim-3">
                <p>Upload a codebase archive (.zip, .rar, .7z) to instantly map your cryptographic assets, identify quantum-vulnerable algorithms (RSA, MD5, SHA-1), and generate a compliance-ready report.</p>
                <div class="features">
                    <div><span>✔</span> Zero Execution</div>
                    <div><span>✔</span> Secret Redaction</div>
                    <div><span>✔</span> Read-Only</div>
                </div>
                <form action="/scan-report" method="post" enctype="multipart/form-data">
                    <input type="file" name="file" accept=".zip,.rar,.7z" required>
                    <button type="submit">Run Cryptographic Scan</button>
                </form>
            </div>
            <div class="footer">Krynthis MVP v0.1.0 &bull; Enterprise Compliance Ready</div>
        </div>
        <script>
            const canvas = document.getElementById('canvas'); const ctx = canvas.getContext('2d');
            canvas.width = window.innerWidth; canvas.height = window.innerHeight;
            const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@#$%^&*';
            const fontSize = 14; const columns = canvas.width / fontSize; const drops = [];
            for (let x = 0; x < columns; x++) drops[x] = 1;
            function draw() {
                ctx.fillStyle = 'rgba(5, 5, 5, 0.05)'; ctx.fillRect(0, 0, canvas.width, canvas.height);
                ctx.fillStyle = '#4facfe'; ctx.font = fontSize + 'px monospace';
                for (let i = 0; i < drops.length; i++) {
                    const text = letters.charAt(Math.floor(Math.random() * letters.length));
                    ctx.fillText(text, i * fontSize, drops[i] * fontSize);
                    if (drops[i] * fontSize > canvas.height && Math.random() > 0.975) drops[i] = 0;
                    drops[i]++;
                }
            }
            setInterval(draw, 50);
            window.addEventListener('resize', () => { canvas.width = window.innerWidth; canvas.height = window.innerHeight; });
        </script>
    </body>
    </html>
    """

# --- Extraction Logic ---
def extract_archive(archive_path: Path, extract_dir: Path):
    filename_lower = archive_path.name.lower()
    if filename_lower.endswith(".zip"):
        with zipfile.ZipFile(archive_path, 'r') as zip_ref: zip_ref.extractall(extract_dir)
        return
    if filename_lower.endswith(".7z"):
        if not HAS_PY7ZR: raise RuntimeError("py7zr not installed.")
        with py7zr.SevenZipFile(archive_path, mode='r') as z: z.extractall(path=extract_dir)
        return
    if filename_lower.endswith(".rar"):
        if HAS_PY7ZR:
            try:
                with py7zr.SevenZipFile(archive_path, mode='r') as z: z.extractall(path=extract_dir)
                return
            except Exception: pass
        if HAS_RARFILE:
            for tool in ["unrar.exe", "unrar", "7z.exe", "7z"]:
                try:
                    rarfile.UNRAR_TOOL = tool
                    with rarfile.RarFile(str(archive_path)) as rf: rf.extractall(path=str(extract_dir))
                    return
                except Exception: continue
        for seven_zip in [r"C:\Program Files\7-Zip\7z.exe", "7z.exe", "7z"]:
            try:
                result = subprocess.run([seven_zip, "x", str(archive_path), f"-o{extract_dir}", "-y"], capture_output=True, text=True, timeout=30)
                if result.returncode == 0: return
            except (FileNotFoundError, subprocess.TimeoutExpired): continue
        raise RuntimeError("Could not extract RAR. Please install 7-Zip or use a .zip file.")
    raise RuntimeError(f"Unsupported format: {archive_path.suffix}")

# --- Scan Endpoint (Returns HTML directly to browser) ---
@app.post("/scan-report", response_class=HTMLResponse)
async def scan_and_get_html(file: UploadFile = File(...)):
    filename_lower = file.filename.lower()
    if not any(filename_lower.endswith(ext) for ext in [".zip", ".rar", ".7z"]):
        raise HTTPException(status_code=400, detail="Only .zip, .rar, and .7z files are supported.")
    
    with tempfile.TemporaryDirectory() as temp_dir:
        archive_path = Path(temp_dir) / file.filename
        with open(archive_path, "wb") as buffer: shutil.copyfileobj(file.file, buffer)
        extract_dir = Path(temp_dir) / "extracted"
        extract_dir.mkdir()
        
        try: extract_archive(archive_path, extract_dir)
        except Exception as e: raise HTTPException(status_code=400, detail=f"Failed to extract archive: {str(e)}")
            
        result = scan_project(extract_dir)
        html_report = to_html(result)
        
        ui_injection = """
        <div style="position: fixed; top: 20px; right: 20px; display: flex; gap: 10px; z-index: 1000;">
            <a href="/" style="background: #0f172a; padding: 10px 20px; border: 1px solid #38bdf8; border-radius: 6px; text-decoration: none; color: #38bdf8; font-weight: bold; box-shadow: 0 4px 6px rgba(0,0,0,0.1);">Scan Another File</a>
        </div>
        """
        html_report = html_report.replace("</body>", ui_injection + "</body>")
        return html_report

# --- API JSON Endpoint ---
@app.post("/scan")
async def scan_uploaded_project(file: UploadFile = File(...)):
    filename_lower = file.filename.lower()
    if not any(filename_lower.endswith(ext) for ext in [".zip", ".rar", ".7z"]):
        raise HTTPException(status_code=400, detail="Only .zip, .rar, and .7z files are supported.")
    
    with tempfile.TemporaryDirectory() as temp_dir:
        archive_path = Path(temp_dir) / file.filename
        with open(archive_path, "wb") as buffer: shutil.copyfileobj(file.file, buffer)
        extract_dir = Path(temp_dir) / "extracted"
        extract_dir.mkdir()
        
        try: extract_archive(archive_path, extract_dir)
        except Exception as e: raise HTTPException(status_code=400, detail=f"Failed to extract archive: {str(e)}")
            
        result = scan_project(extract_dir)
        return {
            "project": file.filename,
            "files_scanned": result.system_profile.file_count,
            "findings_count": len(result.findings),
            "high_severity_count": sum(1 for f in result.findings if f.severity.value == "high"),
            "findings": [f.to_dict() for f in result.findings[:10]]
        }
