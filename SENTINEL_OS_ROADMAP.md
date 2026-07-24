# SentinelOS Capabilities & Feature Roadmap

## Executive Summary
SentinelOS is an AI-powered security orchestrator designed for Static Application Security Testing (SAST), graph-based attack surface analysis, and automated risk scoring. This document outlines its current baseline capabilities alongside technical recommendations for enterprise-grade enhancements.

---

## 🛡️ Current vs. Potential Capabilities

| Capability | Current State | How to Improve / What to Add |
| :--- | :--- | :--- |
| **Static Code Analysis (SAST)** | Prototype AST lineage node | Integrate real SAST engines like **Semgrep**, **Bandit**, or **CodeQL** to parse actual AST syntax trees. |
| **Dependency Scanning (SCA)** | Not included | Add **Software Composition Analysis** using tools like `Trivy` or `pip-audit` to check third-party libraries for known CVEs. |
| **Secret Detection** | Not included | Integrate entropy and regex scanners (e.g., `detect-secrets` or `gitleaks`) to prevent hardcoded credentials from entering codebases. |
| **Dynamic Verification (DAST)** | Static analysis only | Integrate baseline OpenAPI schema validators or automated API test runners (e.g., OWASP ZAP API scanner in staging environments). |
| **Standardized Reporting** | In-memory Pydantic schemas | Support **SARIF** (Static Analysis Results Interchange Format) export for native integration with GitHub Security & GitLab CI/CD. |

---

## 💡 Recommended Architecture Enhancements

### 1. Integrate Real SAST Parsers in `graph_engine.py`
* **Current Prototype:** Uses mock AST finding generation in `static_lineage_node`.
* **Enhancement:** Replace mock findings with direct calls to `semgrep` CLI or Python's native `ast` module.
* **Benefit:** Enables actual detection of code flaws such as SQL injection, unsanitized inputs, and command injection risks.

### 2. Implement Software Composition Analysis (SCA)
* **Current Prototype:** Only analyzes application source code.
* **Enhancement:** Add a dedicated pipeline step inspecting `pyproject.toml`, `uv.lock`, or `requirements.txt` against OSV/NVD vulnerability databases.
* **Benefit:** Flags vulnerable open-source dependencies before deployment.

### 3. Add Infrastructure-as-Code (IaC) Policy Checking
* **Current Prototype:** Focused exclusively on application code files.
* **Enhancement:** Incorporate static analyzers like **Checkov** or **Open Policy Agent (OPA)** to scan Dockerfiles, Kubernetes manifests, and Terraform templates.
* **Benefit:** Prevents cloud misconfigurations and insecure container setups.

### 4. Standardize Findings Output (SARIF Format)
* **Current Prototype:** Uses custom internal Pydantic models in `schemas.py`.
* **Enhancement:** Add an export module mapping `Finding` models into standard OASIS **SARIF v2.1.0** JSON format.
* **Benefit:** Allows seamless integration with GitHub Code Scanning, VS Code SARIF extensions, and enterprise SIEM dashboards.
