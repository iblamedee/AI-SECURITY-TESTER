import uuid
from fastapi import FastAPI, Depends, BackgroundTasks, HTTPException, Response
from config import settings
from schemas import ScanRequest, AgentState
from security import verify_api_key
from orchestrator.graph_engine import engine

app = FastAPI(title=settings.PROJECT_NAME, version="2.0.0")
scan_sessions: dict[str, AgentState] = {}

@app.get("/health", tags=["System"])
async def health_check():
    return {"status": "online", "system": settings.PROJECT_NAME}

@app.post(f"{settings.API_V1_STR}/scan/start", tags=["Scanner"])
async def start_scan(
    request: ScanRequest,
    background_tasks: BackgroundTasks,
    api_key: str = Depends(verify_api_key)
):
    scan_id = str(uuid.uuid4())
    initial_state = AgentState(scan_id=scan_id, request=request)
    scan_sessions[scan_id] = initial_state

    def run_pipeline(sid: str):
        state = scan_sessions[sid]
        final_state_dict = engine.invoke(state.model_dump())
        scan_sessions[sid] = AgentState(**final_state_dict)

    background_tasks.add_task(run_pipeline, scan_id)
    return {"scan_id": scan_id, "status": "QUEUED"}

@app.get(f"{settings.API_V1_STR}/scan/{{scan_id}}", tags=["Scanner"])
async def get_scan_status(scan_id: str, api_key: str = Depends(verify_api_key)):
    if scan_id not in scan_sessions:
        raise HTTPException(status_code=404, detail="Scan session not found")
    return scan_sessions[scan_id]

@app.get(f"{settings.API_V1_STR}/scan/{{scan_id}}/sarif", tags=["Reporting"])
async def download_sarif_report(scan_id: str, api_key: str = Depends(verify_api_key)):
    """Exports findings as standard OASIS SARIF 2.1.0 JSON for GitHub/GitLab ingestion."""
    if scan_id not in scan_sessions:
        raise HTTPException(status_code=404, detail="Scan session not found")
    
    state = scan_sessions[scan_id]
    if not state.sarif_output:
        raise HTTPException(status_code=400, detail="SARIF report not generated yet")
        
    return Response(
        content=str(state.sarif_output).replace("'", '"'),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f"attachment; filename=sentinelos-{scan_id}.sarif"}
    )