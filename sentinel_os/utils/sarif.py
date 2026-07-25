from typing import List, Dict, Any
from sentinel_os.schemas import (
    Finding, Severity, SarifReport, SarifRun, SarifTool, 
    SarifToolDriver, SarifReportingDescriptor, SarifResult, 
    SarifLocation, SarifPhysicalLocation, SarifRegion, SarifMessage
)

class SarifExporter:
    """Translates AgentState findings into OASIS SARIF 2.1.0 JSON format."""

    @staticmethod
    def _map_severity_to_level(severity: Severity) -> str:
        if severity in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        elif severity == Severity.MEDIUM:
            return "warning"
        return "note"

    @classmethod
    def export(cls, findings: List[Finding]) -> Dict[str, Any]:
        rules: List[SarifReportingDescriptor] = []
        results: List[SarifResult] = []
        rule_ids_seen = set()

        for finding in findings:
            # 1. Register Rule Descriptor if new
            if finding.rule_id not in rule_ids_seen:
                rule_ids_seen.add(finding.rule_id)
                rules.append(SarifReportingDescriptor(
                    id=finding.rule_id,
                    name=finding.title,
                    shortDescription=SarifMessage(text=finding.title),
                    fullDescription=SarifMessage(text=finding.description),
                    defaultConfiguration={"level": cls._map_severity_to_level(finding.severity)}
                ))

            # 2. Build SARIF Result location
            loc = SarifLocation(
                physicalLocation=SarifPhysicalLocation(
                    artifactLocation={"uri": finding.affected_asset},
                    region=SarifRegion(startLine=finding.line_number or 1)
                )
            )

            # 3. Create Result Entry
            results.append(SarifResult(
                ruleId=finding.rule_id,
                level=cls._map_severity_to_level(finding.severity),
                message=SarifMessage(text=f"{finding.title}: {finding.description}"),
                locations=[loc]
            ))

        # Assemble Full Report
        report = SarifReport(
            runs=[
                SarifRun(
                    tool=SarifTool(
                        driver=SarifToolDriver(rules=rules)
                    ),
                    results=results
                )
            ]
        )
        return report.model_dump(by_alias=True)