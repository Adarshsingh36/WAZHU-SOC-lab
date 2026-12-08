from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.incidents import router as incidents_router
from app.api.ingestion import router as ingestion_router
from app.db.database import init_db

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="Python SOC Engine",
    description="Wazuh-integrated security monitoring, incident management, and SOC automation",
    version="1.2.0",
    lifespan=lifespan,
)

app.include_router(incidents_router)
app.include_router(ingestion_router)

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def root():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "python-soc-engine",
    }
