from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import assessments, auth, dashboard, hardening, jobs, projects, reports
from app.core.config import settings
from app.core.hardening import SecurityHeadersMiddleware
from app.db.session import init_db
from app.engines.orchestrator import ScanOrchestrator

orchestrator = ScanOrchestrator()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "[http://127.0.0.1:5173](http://127.0.0.1:5173)"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(projects.router)
app.include_router(assessments.router)
app.include_router(dashboard.router)
app.include_router(jobs.router)
app.include_router(reports.router)
app.include_router(hardening.router)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "org": settings.org_name, "tool": "TIRscr", "version": "1.0.0"}


@app.get("/api/v1/system/status")
def system_status() -> dict:
    return {
        "offline_mode": settings.offline_mode,
        "allow_external_network": settings.allow_external_network,
        "db_metadata": settings.load_db_metadata(),
        "engines_available": orchestrator.check_installed_engines(),
    }