"""Core sanitizer for MCP Apps ui:// HTML widget resources and JSON-RPC bridges."""
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse


ALLOWED_UI_MIMES: Set[str] = {"text/html;profile=mcp-app", "text/html+mcp", "text/html"}
UI_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,62}$")
INLINE_EVENT_RE = re.compile(r"<[a-zA-Z][^>]*\bon[a-z]+\s*=", re.IGNORECASE)
JAVASCRIPT_URI_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']\s*javascript:""", re.IGNORECASE)
UNSAFE_EVAL_RE = re.compile(r"\b(?:eval|Function)\s*\(|document\.write\s*\(")
WILDCARD_POSTMESSAGE_RE = re.compile(r"""postMessage\s*\([^;]*,\s*["']\*["']\s*\)""")
INLINE_SCRIPT_RE = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
MESSAGE_LISTENER_RE = re.compile(r"""addEventListener\s*\(\s*["']message["']""", re.IGNORECASE)
ORIGIN_CHECK_RE = re.compile(r"\b(?:event|ev|e|msg)\.origin\b")


class MCPAppsSanitizeError(ValueError):
    """Raised when an MCP Apps UI resource input is structurally invalid."""


@dataclass(frozen=True)
class UISanitizeFinding:
    """Single security or compliance finding in an MCP Apps UI resource."""

    code: str
    severity: str
    path: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {"code": self.code, "severity": self.severity, "path": self.path, "message": self.message}


@dataclass
class UISanitizeReport:
    """Audit report for an MCP Apps ui:// widget resource."""

    valid: bool
    uri: str
    allowed_tools: List[str] = field(default_factory=list)
    csp_directives: Dict[str, List[str]] = field(default_factory=dict)
    findings: List[UISanitizeFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "uri": self.uri,
            "allowed_tools": self.allowed_tools,
            "csp_directives": self.csp_directives,
            "findings": [f.to_dict() for f in self.findings],
        }


def validate_ui_uri(uri: str) -> List[UISanitizeFinding]:
    """Validate an MCP Apps ui:// resource URI against scheme and traversal defects."""
    findings: List[UISanitizeFinding] = []
    if not isinstance(uri, str) or not uri.strip():
        return [UISanitizeFinding("INVALID_UI_URI", "ERROR", "$.uri", "UI URI must be a non-empty string.")]
    parsed = urlparse(uri.strip())
    if parsed.scheme != "ui":
        findings.append(UISanitizeFinding("INVALID_UI_SCHEME", "ERROR", "$.uri", f"Expected 'ui://' scheme, got {parsed.scheme!r}."))
    host = parsed.netloc
    if not host or not UI_HOST_RE.match(host):
        findings.append(UISanitizeFinding("INVALID_UI_HOST", "ERROR", "$.uri", f"Invalid ui:// authority host {host!r}."))
    if parsed.fragment or ".." in parsed.path.split("/") or "\\" in parsed.path:
        findings.append(UISanitizeFinding("UNSAFE_UI_PATH", "ERROR", "$.uri", "ui:// path must not contain traversal or fragments."))
    return findings


def parse_csp(csp_header: str) -> Dict[str, List[str]]:
    """Parse a Content-Security-Policy string into normalized directive -> values."""
    if not isinstance(csp_header, str):
        raise MCPAppsSanitizeError("CSP header must be a string.")
    directives: Dict[str, List[str]] = {}
    for raw_part in csp_header.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        directives[name] = tokens[1:]
    return directives


def audit_csp(directives: Dict[str, List[str]], expected_ancestors: Optional[List[str]] = None) -> List[UISanitizeFinding]:
    """Audit parsed CSP directives for MCP Apps widget isolation."""
    findings: List[UISanitizeFinding] = []
    if not directives:
        return [UISanitizeFinding("MISSING_CSP", "ERROR", "$.csp", "CSP policy is empty or missing.")]

    ancestors = directives.get("frame-ancestors")
    if not ancestors:
        findings.append(UISanitizeFinding("MISSING_FRAME_ANCESTORS", "ERROR", "$.csp.frame-ancestors", "CSP must specify frame-ancestors."))
    else:
        if "*" in ancestors or "http:" in ancestors:
            findings.append(UISanitizeFinding("WILDCARD_FRAME_ANCESTORS", "ERROR", "$.csp.frame-ancestors", "frame-ancestors must not contain '*' or 'http:'."))
        if expected_ancestors:
            missing = [a for a in expected_ancestors if a not in ancestors]
            if missing:
                findings.append(
                    UISanitizeFinding(
                        "MISSING_EXPECTED_ANCESTOR",
                        "ERROR",
                        "$.csp.frame-ancestors",
                        f"Expected host frame-ancestors missing: {missing}",
                    )
                )

    script_src = directives.get("script-src", directives.get("default-src", []))
    if not script_src:
        findings.append(UISanitizeFinding("MISSING_SCRIPT_SRC", "ERROR", "$.csp.script-src", "CSP must restrict script-src or default-src."))
    else:
        for unsafe_tok in ("'unsafe-inline'", "'unsafe-eval'", "*"):
            if unsafe_tok in script_src:
                findings.append(
                    UISanitizeFinding(
                        "UNSAFE_SCRIPT_SRC",
                        "ERROR",
                        "$.csp.script-src",
                        f"script-src forbids {unsafe_tok}.",
                    )
                )

    if directives.get("object-src") != ["'none'"]:
        findings.append(
            UISanitizeFinding("MISSING_OBJECT_SRC_NONE", "WARNING", "$.csp.object-src", "Recommend object-src 'none' in widget CSP.")
        )
    return findings


def scan_widget_html(html: str) -> List[UISanitizeFinding]:
    """Scan MCP App widget HTML for XSS vectors and unsafe postMessage usage."""
    if not isinstance(html, str) or not html.strip():
        return [UISanitizeFinding("EMPTY_WIDGET_HTML", "ERROR", "$.html", "Widget HTML content must be non-empty.")]
    findings: List[UISanitizeFinding] = []
    if INLINE_EVENT_RE.search(html):
        findings.append(UISanitizeFinding("INLINE_EVENT_HANDLER", "ERROR", "$.html", "Inline on*= DOM event handlers are forbidden."))
    if JAVASCRIPT_URI_RE.search(html):
        findings.append(UISanitizeFinding("JAVASCRIPT_URI", "ERROR", "$.html", "javascript: URIs are forbidden in widget markup."))
    if UNSAFE_EVAL_RE.search(html):
        findings.append(UISanitizeFinding("UNSAFE_DYNAMIC_EVAL", "ERROR", "$.html", "eval/Function/document.write are forbidden."))
    if WILDCARD_POSTMESSAGE_RE.search(html):
        findings.append(
            UISanitizeFinding(
                "WILDCARD_POSTMESSAGE_TARGET",
                "ERROR",
                "$.html",
                "postMessage targetOrigin must not be '*'.",
            )
        )
    for match in INLINE_SCRIPT_RE.finditer(html):
        if match.group(1).strip():
            findings.append(
                UISanitizeFinding(
                    "INLINE_SCRIPT_BLOCK",
                    "ERROR",
                    "$.html",
                    "Inline <script> bodies violate strict CSP; bundle external module scripts.",
                )
            )
            break
    if MESSAGE_LISTENER_RE.search(html) and not ORIGIN_CHECK_RE.search(html):
        findings.append(
            UISanitizeFinding(
                "UNVERIFIED_POSTMESSAGE_ORIGIN",
                "ERROR",
                "$.html",
                "window message listener must verify event.origin against allowlist.",
            )
        )
    return findings


def audit_ui_resource(resource: Dict[str, Any]) -> UISanitizeReport:
    """Audit a complete MCP Apps ui:// resource definition."""
    if not isinstance(resource, dict):
        raise MCPAppsSanitizeError("UI resource must be a JSON object.")

    findings: List[UISanitizeFinding] = []
    uri = str(resource.get("uri") or "")
    findings.extend(validate_ui_uri(uri))

    mime = resource.get("mimeType")
    if mime not in ALLOWED_UI_MIMES:
        findings.append(
            UISanitizeFinding(
                "UNSUPPORTED_UI_MIMETYPE",
                "ERROR",
                "$.mimeType",
                f"Expected one of {sorted(ALLOWED_UI_MIMES)}, got {mime!r}.",
            )
        )

    origins = resource.get("postMessageAllowedOrigins")
    valid_origins: List[str] = []
    if not isinstance(origins, list) or not origins:
        findings.append(
            UISanitizeFinding(
                "MISSING_POSTMESSAGE_ORIGINS",
                "ERROR",
                "$.postMessageAllowedOrigins",
                "postMessageAllowedOrigins must list explicit host origins.",
            )
        )
    else:
        for idx, orig in enumerate(origins):
            if not isinstance(orig, str) or orig.strip() in {"*", "null", ""}:
                findings.append(
                    UISanitizeFinding(
                        "INVALID_POSTMESSAGE_ORIGIN",
                        "ERROR",
                        f"$.postMessageAllowedOrigins[{idx}]",
                        f"Unsafe postMessage origin: {orig!r}",
                    )
                )
            else:
                parsed = urlparse(orig.strip())
                if parsed.scheme.lower() != "https" and (parsed.hostname or "").lower() not in {"localhost", "127.0.0.1"}:
                    findings.append(
                        UISanitizeFinding(
                            "INSECURE_POSTMESSAGE_ORIGIN",
                            "ERROR",
                            f"$.postMessageAllowedOrigins[{idx}]",
                            f"Origin must be HTTPS (or localhost): {orig!r}",
                        )
                    )
                else:
                    valid_origins.append(orig.strip())

    csp_raw = resource.get("csp", "")
    directives: Dict[str, List[str]] = {}
    if not isinstance(csp_raw, str) or not csp_raw.strip():
        findings.append(UISanitizeFinding("MISSING_CSP", "ERROR", "$.csp", "CSP string is required."))
    else:
        directives = parse_csp(csp_raw)
        findings.extend(audit_csp(directives, expected_ancestors=valid_origins or None))

    bridge = resource.get("bridgeCapabilities")
    allowed_tools: List[str] = []
    if not isinstance(bridge, dict):
        findings.append(
            UISanitizeFinding(
                "MISSING_BRIDGE_CAPABILITIES",
                "ERROR",
                "$.bridgeCapabilities",
                "bridgeCapabilities object is required to scope JSON-RPC bridge access.",
            )
        )
    else:
        tools = bridge.get("allowedTools")
        if not isinstance(tools, list):
            findings.append(
                UISanitizeFinding("INVALID_ALLOWED_TOOLS", "ERROR", "$.bridgeCapabilities.allowedTools", "allowedTools must be a list.")
            )
        else:
            for idx, t_name in enumerate(tools):
                if not isinstance(t_name, str) or not t_name.strip() or "*" in t_name:
                    findings.append(
                        UISanitizeFinding(
                            "WILDCARD_OR_EMPTY_TOOL_SCOPE",
                            "ERROR",
                            f"$.bridgeCapabilities.allowedTools[{idx}]",
                            f"Disallowed bridge tool scope: {t_name!r}",
                        )
                    )
                else:
                    allowed_tools.append(t_name.strip())
        if bridge.get("allowHostNavigation", False) is True:
            findings.append(
                UISanitizeFinding(
                    "HOST_NAVIGATION_ENABLED",
                    "WARNING",
                    "$.bridgeCapabilities.allowHostNavigation",
                    "Host top-level navigation from widgets should normally remain disabled.",
                )
            )

    findings.extend(scan_widget_html(resource.get("html", "")))
    has_error = any(f.severity == "ERROR" for f in findings)
    return UISanitizeReport(
        valid=not has_error,
        uri=uri,
        allowed_tools=allowed_tools,
        csp_directives=directives,
        findings=findings,
    )
