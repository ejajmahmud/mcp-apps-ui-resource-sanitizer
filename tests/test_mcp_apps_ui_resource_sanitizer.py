import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mcp_apps_ui_resource_sanitizer import (
    MCPAppsSanitizeError,
    audit_csp,
    audit_ui_resource,
    parse_csp,
    scan_widget_html,
    validate_ui_uri,
)
from mcp_apps_ui_resource_sanitizer.cli import main


class TestMcpAppsUiResourceSanitizer(unittest.TestCase):
    def _valid_resource(self):
        return {
            "uri": "ui://dash/metrics.html",
            "mimeType": "text/html;profile=mcp-app",
            "csp": "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors https://host.example.com",
            "postMessageAllowedOrigins": ["https://host.example.com"],
            "bridgeCapabilities": {"allowedTools": ["get_metrics"], "allowHostNavigation": False},
            "html": "<!doctype html><html><body><div id='root'></div><script type='module' src='/main.js'></script></body></html>",
        }

    def test_valid_ui_resource_passes(self):
        report = audit_ui_resource(self._valid_resource())
        self.assertTrue(report.valid)
        self.assertEqual(report.allowed_tools, ["get_metrics"])
        self.assertIn("frame-ancestors", report.csp_directives)

    def test_uri_traversal_and_scheme_rejected(self):
        codes = {f.code for f in validate_ui_uri("https://bad/../etc/passwd#x")}
        self.assertIn("INVALID_UI_SCHEME", codes)
        self.assertIn("UNSAFE_UI_PATH", codes)

    def test_csp_audit_blocks_unsafe_inline_and_wildcard_ancestors(self):
        directives = parse_csp("script-src 'unsafe-inline' 'unsafe-eval'; frame-ancestors *")
        codes = {f.code for f in audit_csp(directives, expected_ancestors=["https://host.example.com"])}
        self.assertIn("WILDCARD_FRAME_ANCESTORS", codes)
        self.assertIn("MISSING_EXPECTED_ANCESTOR", codes)
        self.assertIn("UNSAFE_SCRIPT_SRC", codes)

    def test_html_scanner_detects_xss_and_unverified_postmessage(self):
        html = (
            "<a href='javascript:alert(1)' onclick='x()'>go</a>"
            "<script>window.addEventListener('message', (e) => eval(e.data));"
            "window.parent.postMessage('hi', '*');</script>"
        )
        codes = {f.code for f in scan_widget_html(html)}
        self.assertIn("INLINE_EVENT_HANDLER", codes)
        self.assertIn("JAVASCRIPT_URI", codes)
        self.assertIn("UNSAFE_DYNAMIC_EVAL", codes)
        self.assertIn("WILDCARD_POSTMESSAGE_TARGET", codes)
        self.assertIn("INLINE_SCRIPT_BLOCK", codes)
        self.assertIn("UNVERIFIED_POSTMESSAGE_ORIGIN", codes)

    def test_wildcard_bridge_tool_rejected(self):
        res = self._valid_resource()
        res["bridgeCapabilities"]["allowedTools"] = ["admin_*"]
        report = audit_ui_resource(res)
        self.assertFalse(report.valid)
        self.assertIn("WILDCARD_OR_EMPTY_TOOL_SCOPE", {f.code for f in report.findings})

        with self.assertRaises(MCPAppsSanitizeError):
            audit_ui_resource("not-a-dict")

    def test_cli_demo_and_input(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        demo_out = json.loads(buf.getvalue())
        self.assertTrue(demo_out["reports"][0]["valid"])
        self.assertFalse(demo_out["reports"][1]["valid"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "ui.json"
            p.write_text(json.dumps(self._valid_resource()), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["valid"])


if __name__ == "__main__":
    unittest.main()
