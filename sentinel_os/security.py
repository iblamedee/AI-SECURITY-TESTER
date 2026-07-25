from fastapi import Security, HTTPException, status, Query, Request
from fastapi.security import APIKeyHeader
from sentinel_os.config import settings

api_key_header = APIKeyHeader(name=settings.API_KEY_HEADER_NAME, auto_error=False)

async def verify_api_key(
    request: Request,
    header_key: str = Security(api_key_header),
    query_key: str = Query(None, alias="api_key")
):
    key = header_key or query_key
    if not key or key != settings.ADMIN_API_KEY:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API Key",
            headers={"WWW-Authenticate": "APIKey"},
        )
    return key