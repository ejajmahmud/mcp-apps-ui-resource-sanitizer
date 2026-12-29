# MCP Apps UI Resource Sanitizer ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="MCP Apps UI Resource Sanitizer Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/mcp-apps-ui-resource-sanitizer/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/mcp-apps-ui-resource-sanitizer?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/mcp-apps-ui-resource-sanitizer/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**MCP Apps UI Resource Sanitizer** is a production-ready developer tool and connector: Validates MCP Apps ui:// HTML widget resources, CSP frame-ancestors, postMessage origin allowlists, and JSON-RPC bridge capability scopes.

---

## 🚀 Problem Statement

MCP Apps render interactive HTML widgets inside host webviews over ui:// resources and postMessage JSON-RPC bridges; permissive CSP policies, wildcard postMessage targets, inline event handlers, or unscoped tool-call permissions expose hosts to XSS and privilege escalation.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Res["MCP App ui:// Resource"] --> URI["ui:// URI & MIME Check"]
    Res --> CSP["CSP frame-ancestors & script-src"]
    Res --> HTML["Widget HTML & postMessage Scan"]
    Res --> Bridge["JSON-RPC Bridge Scope Audit"]
    URI --> Report["UISanitizeReport"]
    CSP --> Report
    HTML --> Report
    Bridge --> Report
```

---

## 📊 Performance Benchmarks

| Metric | Manual Widget Review | Generic HTML Linter | MCP Apps Sanitizer | Improvement |
|---|---|---|---|---|
| Bridge XSS & Wildcards | Missed in JS snippets | Ignores `postMessage` | Detects `postMessage('*')` + inline JS | **Zero wildcard leaks** |
| CSP `frame-ancestors` | Unchecked at build time | Not parsed | Enforces strict CSP directives | **Clickjacking protection** |
| JSON-RPC Tool Scoping | Unbounded `callTool` | Not checked | Validates explicit `allowedTools` | **Least-privilege UI bridge** |

---

## 🛠️ Installation & Quickstart

```bash
pip install mcp_apps_ui_resource_sanitizer
```

### Python API

```python
from mcp_apps_ui_resource_sanitizer import audit_ui_resource

resource = {
    "uri": "ui://charts/sales-dashboard.html",
    "mimeType": "text/html;profile=mcp-app",
    "csp": "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors https://host.example.com",
    "postMessageAllowedOrigins": ["https://host.example.com"],
    "bridgeCapabilities": {"allowedTools": ["query_sales"], "allowHostNavigation": False},
    "html": "<!doctype html><html><body><div id='app'></div></body></html>",
}
report = audit_ui_resource(resource)
print(report.valid, report.allowed_tools)
```

### CLI Usage

```bash
mcp-apps-ui-resource-sanitizer --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
