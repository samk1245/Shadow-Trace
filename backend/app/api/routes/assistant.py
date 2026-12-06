"""Grounded AI Security Assistant REST API route."""

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_app_settings, get_current_auth, get_db
from app.core.config import Settings
from app.schemas.incidents_reports import AssistantChatRequest, AssistantChatResponse
from app.services.ai_assistant import run_security_assistant

router = APIRouter(prefix="/assistant", tags=["AI Security Assistant"])


@router.post(
    "/chat",
    response_model=AssistantChatResponse,
    summary="Ask the grounded ShadowTrace AI Security Assistant about scan telemetry",
)
async def chat_with_assistant(
    payload: AssistantChatRequest,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AssistantChatResponse:
    """Answer questions using workspace records + external LLM or deterministic rule fallback."""
    return await run_security_assistant(
        db,
        payload=payload,
        workspace=auth.workspace,
        user_id=auth.user.id,
        settings=settings,
    )
