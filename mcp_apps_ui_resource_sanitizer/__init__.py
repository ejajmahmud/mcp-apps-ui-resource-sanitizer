"""MCP Apps ui:// Resource, CSP, postMessage & JSON-RPC Bridge Sanitizer."""
from .core import (
    ALLOWED_UI_MIMES,
    MCPAppsSanitizeError,
    UISanitizeFinding,
    UISanitizeReport,
    audit_csp,
    audit_ui_resource,
    parse_csp,
    scan_widget_html,
    validate_ui_uri,
)

__version__ = "0.1.0"
__all__ = [
    "ALLOWED_UI_MIMES",
    "MCPAppsSanitizeError",
    "UISanitizeFinding",
    "UISanitizeReport",
    "audit_csp",
    "audit_ui_resource",
    "parse_csp",
    "scan_widget_html",
    "validate_ui_uri",
]
