"""CLI entrypoint for mcp-apps-ui-resource-sanitizer."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import MCPAppsSanitizeError, audit_ui_resource


def _demo_resources() -> List[Dict[str, Any]]:
    return [
        {
            "uri": "ui://analytics/revenue-chart.html",
            "mimeType": "text/html;profile=mcp-app",
            "csp": "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors https://workspace.example.com",
            "postMessageAllowedOrigins": ["https://workspace.example.com"],
            "bridgeCapabilities": {"allowedTools": ["fetch_revenue_series"], "allowHostNavigation": False},
            "html": "<!doctype html><html><body><main id='chart'></main><script type='module' src='/app.js'></script></body></html>",
        },
        {
            "uri": "http://bad/../secret.html",
            "mimeType": "application/javascript",
            "csp": "script-src 'unsafe-inline' *; frame-ancestors *",
            "postMessageAllowedOrigins": ["*"],
            "bridgeCapabilities": {"allowedTools": ["*"], "allowHostNavigation": True},
            "html": "<div onclick='steal()'></div><script>window.parent.postMessage({x:1}, '*');</script>",
        },
    ]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-apps-ui-resource-sanitizer",
        description="Sanitize MCP Apps ui:// HTML widget resources, CSP policies, and JSON-RPC bridge scopes.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in valid and unsafe MCP Apps widget demos")
    parser.add_argument("--input", type=str, help="Path to JSON UI resource descriptor")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        reports = [audit_ui_resource(item).to_dict() for item in _demo_resources()]
        if args.json:
            print(json.dumps({"demo": True, "reports": reports}, indent=2))
        else:
            for idx, rep in enumerate(reports, start=1):
                print(f"demo[{idx}] uri={rep['uri']} valid={rep['valid']} findings={len(rep['findings'])}")
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        resource = json.loads(Path(args.input).read_text(encoding="utf-8"))
        report = audit_ui_resource(resource)
    except (OSError, json.JSONDecodeError, MCPAppsSanitizeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"uri={report.uri} valid={report.valid} allowed_tools={report.allowed_tools} findings={len(report.findings)}")
        for finding in report.findings:
            print(f"[{finding.severity}] {finding.code} ({finding.path}): {finding.message}")
    return 0 if report.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
