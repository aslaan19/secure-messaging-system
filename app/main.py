"""
Secure Web Messaging System - Main Application
FastAPI backend with AES-GCM encryption and RSA signatures
"""

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
import uvicorn

from .api.routes import router as api_router
from .database.db import init_db

# Create FastAPI app
app = FastAPI(
    title="Secure Messaging System",
    description="A secure web messaging system using AES-GCM encryption and RSA digital signatures",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static files and templates
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")

# Include API routes
app.include_router(api_router, prefix="/api", tags=["API"])


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    """Serve the main web interface."""
    return templates.TemplateResponse("index.html", {"request": request})


@app.on_event("startup")
async def startup_event():
    """Initialize database on startup."""
    print("=" * 50)
    print("Secure Messaging System Starting...")
    print("=" * 50)
    init_db()
    print("Database initialized!")
    print("Server running at http://localhost:8000")
    print("API docs at http://localhost:8000/docs")
    print("=" * 50)


if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)