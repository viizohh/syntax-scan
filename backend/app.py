#!/usr/bin/env python3
"""
Security Scanner API - FastAPI backend
Ephemeral scans - no database storage
Results returned in-memory only
"""

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import FileResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, validator
import tempfile
import os
from pathlib import Path

from scanner import SecurityScanner
from report_generator import MarkdownReportGenerator, PDFReportGenerator

app = FastAPI(title="Security Scanner", version="1.0.0")

# CORS for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static files (frontend)
STATIC_DIR = Path(__file__).parent.parent / "frontend"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class ScanRequest(BaseModel):
    domain: str

    @validator('domain')
    def validate_domain(cls, v):
        # Remove protocol if present
        v = v.replace('https://', '').replace('http://', '')
        # Remove trailing slash
        v = v.rstrip('/')
        # Remove www if present (optional)
        # v = v.replace('www.', '')
        # Basic validation
        if not v or '.' not in v:
            raise ValueError('Invalid domain format')
        return v


# In-memory cache for recent scans (expires after process restart)
# For production, use Redis with TTL
SCAN_CACHE = {}


@app.get("/")
async def root():
    """Redirect to home page"""
    return FileResponse(str(STATIC_DIR / "home.html"))


@app.get("/home")
async def home():
    """Home page"""
    return FileResponse(str(STATIC_DIR / "home.html"))


@app.get("/scan")
async def scan_page():
    """Scan page"""
    return FileResponse(str(STATIC_DIR / "scan.html"))


@app.get("/about")
async def about():
    """About page"""
    return FileResponse(str(STATIC_DIR / "about.html"))


@app.get("/contact")
async def contact():
    """Contact page"""
    return FileResponse(str(STATIC_DIR / "contact.html"))


@app.post("/api/scan")
async def scan_domain(request: ScanRequest):
    """
    Run security scan on domain
    Returns results in JSON (ephemeral - not stored)
    """
    try:
        # Check cache first (5 minute cache)
        cache_key = request.domain
        if cache_key in SCAN_CACHE:
            return {"cached": True, **SCAN_CACHE[cache_key]}

        # Run scan
        scanner = SecurityScanner(request.domain)
        results = scanner.scan_all()

        # Cache results (in-memory only)
        SCAN_CACHE[cache_key] = results

        return results

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")


@app.post("/api/report/markdown")
async def generate_markdown_report(request: ScanRequest, background_tasks: BackgroundTasks):
    """
    Generate and download Markdown report
    File is temporary and deleted after download
    """
    try:
        # Get scan results (from cache or run new scan)
        if request.domain in SCAN_CACHE:
            results = SCAN_CACHE[request.domain]
        else:
            scanner = SecurityScanner(request.domain)
            results = scanner.scan_all()

        # Generate markdown report
        generator = MarkdownReportGenerator(results)
        markdown_content = generator.generate()

        # Create temporary file
        temp_file = tempfile.NamedTemporaryFile(
            mode='w',
            suffix='.md',
            delete=False,
            prefix=f"security-scan-{request.domain.replace('.', '-')}-"
        )
        temp_file.write(markdown_content)
        temp_file.close()

        # Schedule file deletion after response
        background_tasks.add_task(cleanup_temp_file, temp_file.name)

        # Return file
        return FileResponse(
            path=temp_file.name,
            filename=f"security-scan-{request.domain}-{results['scan_id']}.md",
            media_type="text/markdown"
        )

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Report generation failed: {str(e)}")


@app.post("/api/report/pdf")
async def generate_pdf_report(request: ScanRequest, background_tasks: BackgroundTasks):
    """
    Generate and download PDF report
    File is temporary and deleted after download
    """
    try:
        # Get scan results
        if request.domain in SCAN_CACHE:
            results = SCAN_CACHE[request.domain]
        else:
            scanner = SecurityScanner(request.domain)
            results = scanner.scan_all()

        # Generate PDF report
        generator = PDFReportGenerator(results)
        pdf_path = generator.generate()

        # Schedule file deletion
        background_tasks.add_task(cleanup_temp_file, pdf_path)

        # Return file
        return FileResponse(
            path=pdf_path,
            filename=f"security-scan-{request.domain}-{results['scan_id']}.pdf",
            media_type="application/pdf"
        )

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"PDF generation failed: {str(e)}")


def cleanup_temp_file(filepath: str):
    """Delete temporary file after response sent"""
    try:
        if os.path.exists(filepath):
            os.remove(filepath)
    except:
        pass


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "security-scanner"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
