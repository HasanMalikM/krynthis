"""Krynthis Enterprise API (MVP Demo)."""
import shutil
import tempfile
import zipfile
import subprocess
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException, Request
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

# --- Beautiful Homepage UI ---
@app.get("/", response_class=HTMLResponse)
def home_page():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <title>Krynthis Enterprise - Upload</title>
        <style>
            body { font-family: 'Segoe UI', system-ui, sans-serif; background: #f9fafb; color: #333; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
            .card { background: #fff; padding: 3rem; border-radius: 12px; box-shadow: 0 10px 15px -3px rgba(0,0,0,0.1); text-align: center; max-width: 500px; width: 100%; }
            h1 { color: #0f172a; margin-top: 0; font-size: 2rem; }
            p { color: #64748b; margin-bottom: 2rem; }
            form { display: flex; flex-direction: column; gap: 1rem; }
            input[type="file"] { padding: 1rem; border: 2px dashed #cbd5e1; border-radius: 8px; background: #f8fafc; cursor: pointer; }
            button { background: #0284c7; color: #fff; border: none; padding: 1rem; border-radius: 8px; font-size: 1rem; font-weight: bold; cursor: pointer; transition: background 0.2s; }
            button:hover { background: #0369a1; }
        </style>
    </head>
    <body>
        <div class="card">
            <h1>Krynthis Enterprise</h1>
            <p>Upload a .zip or .rar archive of your codebase. The scanner will perform a read-only analysis and generate a report.</p>
            <form action="/scan-report" method="post" enctype="multipart/form-data">
                <input type="file" name="file" accept=".zip,.rar,.7z" required>
                <button type="submit">Run Cryptographic Scan</button>
            </form>
        </div>
    </body>
    </html>
    """

# --- Extraction Logic ---
def extract_archive(archive_path: Path, extract_dir: Path):
    filename_lower = archive_path.name.lower()
    
    if filename_lower.endswith(".zip"):
        with zipfile.ZipFile(archive_path, 'r') as zip_ref:
            zip_ref.extractall(extract_dir)
        return
    
    if filename_lower.endswith(".7z"):
        if not HAS_PY7ZR:
            raise RuntimeError("py7zr not installed.")
        with py7zr.SevenZipFile(archive_path, mode='r') as z:
            z.extractall(path=extract_dir)
        return
    
    if filename_lower.endswith(".rar"):
        if HAS_PY7ZR:
            try:
                with py7zr.SevenZipFile(archive_path, mode='r') as z:
                    z.extractall(path=extract_dir)
                return
            except Exception:
                pass
        
        if HAS_RARFILE:
            for tool in ["unrar.exe", "unrar", "7z.exe", "7z"]:
                try:
                    rarfile.UNRAR_TOOL = tool
                    with rarfile.RarFile(str(archive_path)) as rf:
                        rf.extractall(path=str(extract_dir))
                    return
                except Exception:
                    continue

        for seven_zip in [r"C:\Program Files\7-Zip\7z.exe", "7z.exe", "7z"]:
            try:
                result = subprocess.run(
                    [seven_zip, "x", str(archive_path), f"-o{extract_dir}", "-y"],
                    capture_output=True, text=True, timeout=30
                )
                if result.returncode == 0:
                    return
            except (FileNotFoundError, subprocess.TimeoutExpired):
                continue
        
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
        with open(archive_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
            
        extract_dir = Path(temp_dir) / "extracted"
        extract_dir.mkdir()
        
        try:
            extract_archive(archive_path, extract_dir)
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Failed to extract archive: {str(e)}")
            
        result = scan_project(extract_dir)
        html_report = to_html(result)
        
        # Inject a "Back / Download" button into the HTML string
        ui_injection = """
        <div style="position: fixed; top: 20px; right: 20px; display: flex; gap: 10px; z-index: 1000;">
            <a href="/" style="background: #fff; padding: 10px 20px; border: 1px solid #cbd5e1; border-radius: 6px; text-decoration: none; color: #333; font-weight: bold; box-shadow: 0 4px 6px rgba(0,0,0,0.05);">Scan Another File</a>
        </div>
        """
        html_report = html_report.replace("</body>", ui_injection + "</body>")
        
        return html_report

# --- API JSON Endpoint (For CI/CD Integrations) ---
@app.post("/scan")
async def scan_uploaded_project(file: UploadFile = File(...)):
    filename_lower = file.filename.lower()
    if not any(filename_lower.endswith(ext) for ext in [".zip", ".rar", ".7z"]):
        raise HTTPException(status_code=400, detail="Only .zip, .rar, and .7z files are supported.")
    
    with tempfile.TemporaryDirectory() as temp_dir:
        archive_path = Path(temp_dir) / file.filename
        with open(archive_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
            
        extract_dir = Path(temp_dir) / "extracted"
        extract_dir.mkdir()
        
        try:
            extract_archive(archive_path, extract_dir)
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Failed to extract archive: {str(e)}")
            
        result = scan_project(extract_dir)
        return {
            "project": file.filename,
            "files_scanned": result.system_profile.file_count,
            "findings_count": len(result.findings),
            "high_severity_count": sum(1 for f in result.findings if f.severity.value == "high"),
            "findings": [f.to_dict() for f in result.findings[:10]]
        }
