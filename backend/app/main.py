from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .config import APP_VERSION, FRONTEND_DIST_DIR, ensure_data_dirs
from .database import db
from .routers import config_dec, files, health, tasks
from .services.pipeline import pipeline_manager
from .tool_registry import tool_registry


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_data_dirs()
    db.recover_interrupted_tasks()
    tool_registry.refresh()
    yield
    pipeline_manager.shutdown()


app = FastAPI(
    title="Firmware Decrypt Web Platform",
    description="Local firmware static analysis, entropy visualization, pseudo-encryption auto-repair, proprietary decryption, and recursive extraction platform.",
    version=APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router)
app.include_router(tasks.router)
app.include_router(files.router)
app.include_router(config_dec.router)


# Serve built frontend static assets from frontend/dist/ on the same origin
if (FRONTEND_DIST_DIR / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST_DIR / "assets")), name="frontend-assets")


@app.get("/{full_path:path}", include_in_schema=False)
def serve_spa(full_path: str):
    if full_path.startswith("api/") or full_path == "api":
        raise HTTPException(status_code=404, detail="API endpoint not found")

    if FRONTEND_DIST_DIR.is_dir():
        # Serve direct top-level static files (favicon.svg, robots.txt, etc.) safely
        if full_path:
            cand = (FRONTEND_DIST_DIR / full_path).resolve()
            try:
                cand.relative_to(FRONTEND_DIST_DIR.resolve())
                if cand.is_file():
                    return FileResponse(str(cand))
            except ValueError:
                pass
        index_html = FRONTEND_DIST_DIR / "index.html"
        if index_html.is_file():
            return FileResponse(str(index_html))

    return JSONResponse(
        {
            "service": "Firmware Decrypt Web Platform API",
            "version": APP_VERSION,
            "docs": "/docs",
            "note": "frontend/dist/ not found; build frontend with `cd frontend && npm run build`.",
        }
    )
