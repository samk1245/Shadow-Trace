"""Central API router aggregating all versioned ShadowTrace endpoints."""

from fastapi import APIRouter

from app.api.routes.activity import router as activity_router
from app.api.routes.analyze import router as analyze_router
from app.api.routes.assistant import router as assistant_router
from app.api.routes.auth import router as auth_router
from app.api.routes.dashboard import router as dashboard_router
from app.api.routes.health import router as health_router
from app.api.routes.incidents import router as incidents_router
from app.api.routes.notifications import router as notifications_router
from app.api.routes.search import router as search_router
from app.api.routes.settings import router as settings_router
from app.api.routes.threats import router as threats_router

api_router = APIRouter()
api_router.include_router(health_router)
api_router.include_router(auth_router)
api_router.include_router(settings_router)
api_router.include_router(analyze_router)
api_router.include_router(dashboard_router)
api_router.include_router(threats_router)
api_router.include_router(incidents_router)
api_router.include_router(assistant_router)
api_router.include_router(notifications_router)
api_router.include_router(activity_router)
api_router.include_router(search_router)
