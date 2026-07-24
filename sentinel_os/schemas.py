from typing import List, Optional, Dict, Any
from enum import Enum
from pydantic import BaseModel, Field

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

class FindingCategory(str, Enum):
    SAST = "SAST"
    SCA = "SCA"
    SECRET = "SECRET"
    IAC = "IAC"

class Finding(BaseModel):
    id: str
    category: FindingCategory
    title: str
    description: str
    severity: Severity
    affected_asset: str
    line_number: Optional[int] = 1
    cve_id: Optional[str] = None
    rule_id: str
    remediation_suggestion: Optional[str] = None

class ScanRequest(BaseModel):
    target_repo: str
    whitelisted_domains: List[str] = Field(default_factory=list)
    cloud_scope: Optional[Dict[str, Any]] = None

class AgentState(BaseModel):
    scan_id: str
    request: ScanRequest
    findings: List[Finding] = Field(default_factory=list)
    graph_triples: List[Dict[str, Any]] = Field(default_factory=list)
    choke_points: List[str] = Field(default_factory=list)
    sarif_output: Optional[Dict[str, Any]] = None
    current_step: str = "INIT"

# =====================================================================
# SARIF 2.1.0 Schema Models (GitHub / GitLab Compatible)
# =====================================================================

class SarifMessage(BaseModel):
    text: str

class SarifRegion(BaseModel):
    startLine: int = 1

class SarifPhysicalLocation(BaseModel):
    artifactLocation: Dict[str, str]
    region: Optional[SarifRegion] = None

class SarifLocation(BaseModel):
    physicalLocation: SarifPhysicalLocation

class SarifReportingDescriptor(BaseModel):
    id: str
    name: str
    shortDescription: SarifMessage
    fullDescription: SarifMessage
    defaultConfiguration: Dict[str, str]

class SarifToolDriver(BaseModel):
    name: str = "SentinelOS AI Agent"
    version: str = "2.0.0"
    informationUri: str = "https://github.com/sentinelos/sentinelos"
    rules: List[SarifReportingDescriptor] = Field(default_factory=list)

class SarifTool(BaseModel):
    driver: SarifToolDriver

class SarifResult(BaseModel):
    ruleId: str
    level: str  # "error", "warning", or "note"
    message: SarifMessage
    locations: List[SarifLocation]

class SarifRun(BaseModel):
    tool: SarifTool
    results: List[SarifResult] = Field(default_factory=list)

class SarifReport(BaseModel):
    schema_uri: str = Field(
        default="https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        alias="$schema"
    )
    version: str = "2.1.0"
    runs: List[SarifRun]