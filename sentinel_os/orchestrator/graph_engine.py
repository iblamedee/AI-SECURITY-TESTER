from langgraph.graph import StateGraph, END
from sentinel_os.schemas import AgentState
from sentinel_os.tools.scanners import AgenticScannerSuite
from sentinel_os.utils.sarif import SarifExporter
from sentinel_os.database.graph import graph_db

def scope_validator_agent(state: AgentState) -> AgentState:
    state.current_step = "SCOPE_VALIDATION"
    state.request.whitelisted_domains = [d for d in state.request.whitelisted_domains if d]
    return state

def sast_agent_node(state: AgentState) -> AgentState:
    state.current_step = "AGENTIC_SAST_ANALYSIS"
    findings = AgenticScannerSuite.run_sast_scan(state.request.target_repo)
    state.findings.extend(findings)
    return state

def sca_agent_node(state: AgentState) -> AgentState:
    state.current_step = "AGENTIC_SCA_ANALYSIS"
    findings = AgenticScannerSuite.run_sca_scan(state.request.target_repo)
    state.findings.extend(findings)
    return state

def secret_agent_node(state: AgentState) -> AgentState:
    state.current_step = "AGENTIC_SECRET_DETECTION"
    findings = AgenticScannerSuite.run_secret_scan(state.request.target_repo)
    state.findings.extend(findings)
    return state

def iac_agent_node(state: AgentState) -> AgentState:
    state.current_step = "AGENTIC_IAC_AUDIT"
    findings = AgenticScannerSuite.run_iac_scan(state.request.target_repo)
    state.findings.extend(findings)
    return state

def choke_point_agent_node(state: AgentState) -> AgentState:
    state.current_step = "KNOWLEDGE_GRAPH_ANALYSIS"
    for finding in state.findings:
        graph_db.add_finding_triple(
            scan_id=state.scan_id,
            source=state.request.target_repo,
            relation=f"EXPOSES_{finding.category.value}",
            target=finding.affected_asset,
            severity=finding.severity.value
        )
    choke_points = graph_db.find_choke_points(state.scan_id)
    state.choke_points = [cp["choke_point_node"] for cp in choke_points]
    return state

def sarif_exporter_agent_node(state: AgentState) -> AgentState:
    state.current_step = "SARIF_REPORT_GENERATION"
    state.sarif_output = SarifExporter.export(state.findings)
    return state

# Construct Stateful Graph DAG
workflow = StateGraph(AgentState)

workflow.add_node("validate_scope", scope_validator_agent)
workflow.add_node("sast_scan", sast_agent_node)
workflow.add_node("sca_scan", sca_agent_node)
workflow.add_node("secret_scan", secret_agent_node)
workflow.add_node("iac_scan", iac_agent_node)
workflow.add_node("choke_point_analysis", choke_point_agent_node)
workflow.add_node("generate_sarif", sarif_exporter_agent_node)

workflow.set_entry_point("validate_scope")
workflow.add_edge("validate_scope", "sast_scan")
workflow.add_edge("sast_scan", "sca_scan")
workflow.add_edge("sca_scan", "secret_scan")
workflow.add_edge("secret_scan", "iac_scan")
workflow.add_edge("iac_scan", "choke_point_analysis")
workflow.add_edge("choke_point_analysis", "generate_sarif")
workflow.add_edge("generate_sarif", END)

engine = workflow.compile()