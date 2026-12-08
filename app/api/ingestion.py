from fastapi import APIRouter, HTTPException, Query

from app.services.wazuh_ingestion import ingest_wazuh_alerts

router = APIRouter(prefix="/api/ingestion", tags=["Wazuh Ingestion"])


@router.post("/wazuh")
def ingest_from_wazuh(
    limit: int = Query(default=100, ge=1, le=1000),
    minimum_score: int = Query(default=30, ge=0, le=100),
):
    try:
        return ingest_wazuh_alerts(limit=limit, minimum_score=minimum_score)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Wazuh ingestion failed: {exc}",
        ) from exc
