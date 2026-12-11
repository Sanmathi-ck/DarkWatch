import asyncio
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router as api_router
from app.auth.router import router as auth_router
from app.config import get_settings
from app.database.session import init_db
from app.monitoring.scheduler import monitoring_background_loop

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    stop_event = asyncio.Event()
    task = asyncio.create_task(monitoring_background_loop(stop_event))
    try:
        yield
    finally:
        stop_event.set()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="DarkWatch API",
    description="Website Security, Digital Exposure Detection and Threat Intelligence Platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=False if settings.cors_origins_list == ["*"] else True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(api_router)


@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": "DarkWatch", "version": "1.0.0"}
