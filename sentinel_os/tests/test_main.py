import pytest
from unittest.mock import patch
from fastapi.testclient import TestClient
from sentinel_os.main import app, scan_sessions
from sentinel_os.config import settings

client = TestClient(app)
VALID_HEADERS = {settings.API_KEY_HEADER_NAME: settings.ADMIN_API_KEY}

@pytest.fixture(autouse=True)
def clear_scan_sessions():
    scan_sessions.clear()

@patch("sentinel_os.database.graph.graph_db.add_finding_triple")
@patch("sentinel_os.database.graph.graph_db.find_choke_points")
def test_full_agent_workflow_and_sarif_export(mock_choke_points, mock_add_triple):
    mock_add_triple.return_value = None
    mock_choke_points.return_value = [{"choke_point_node": "org/repo/src/db/query.py", "incoming_paths": 3}]

    # 1. Trigger Scan
    start_resp = client.post(
        f"{settings.API_V1_STR}/scan/start",
        headers=VALID_HEADERS,
        json={"target_repo": "org/test-repo", "whitelisted_domains": ["api.example.com"]}
    )
    assert start_resp.status_code == 200
    scan_id = start_resp.json()["scan_id"]

    # 2. Get Status (All 4 tools executed)
    status_resp = client.get(
        f"{settings.API_V1_STR}/scan/{scan_id}",
        headers=VALID_HEADERS
    )
    assert status_resp.status_code == 200
    data = status_resp.json()
    
    # Assert findings from SAST, SCA, Secret, and IaC tools
    assert len(data["findings"]) >= 4
    categories = {f["category"] for f in data["findings"]}
    assert {"SAST", "SCA", "SECRET", "IAC"}.issubset(categories)

    # 3. Export SARIF Report
    sarif_resp = client.get(
        f"{settings.API_V1_STR}/scan/{scan_id}/sarif",
        headers=VALID_HEADERS
    )
    assert sarif_resp.status_code == 200
    assert "application/sarif+json" in sarif_resp.headers["content-type"]