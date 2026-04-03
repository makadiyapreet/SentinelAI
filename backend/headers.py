"""
SentinelAI Security Headers Module

Injects security response headers on all outgoing responses.

Headers conform to OWASP best practices and industry standards.
"""

from typing import Optional
from dataclasses import dataclass


@dataclass
class SecurityHeadersConfig:
    """Configuration for security headers."""
    
    # Clickjacking prevention
    x_frame_options: str = "DENY"
    
    # MIME type sniffing prevention
    x_content_type_options: str = "nosniff"
    
    # XSS filter (legacy browsers)
    x_xss_protection: str = "1; mode=block"
    
    # Content Security Policy
    content_security_policy: str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'"
    
    # HTTPS enforcement
    strict_transport_security: str = "max-age=31536000; includeSubDomains; preload"
    
    # Referrer policy
    referrer_policy: str = "strict-origin-when-cross-origin"
    
    # Permissions/Feature policy
    permissions_policy: str = "camera=(), microphone=(), geolocation=(), payment=()"
    
    # Cache control for sensitive pages
    cache_control: Optional[str] = None
    
    # Cross-Origin policies
    cross_origin_opener_policy: str = "same-origin"
    cross_origin_embedder_policy: Optional[str] = None
    cross_origin_resource_policy: str = "same-origin"


DEFAULT_HEADERS = SecurityHeadersConfig()


def get_security_headers(config: Optional[SecurityHeadersConfig] = None) -> dict[str, str]:
    """
    Get security headers dictionary.
    
    Args:
        config: Optional custom configuration
        
    Returns:
        Dictionary of header name -> value
    """
    cfg = config or DEFAULT_HEADERS
    
    headers = {
        "X-Frame-Options": cfg.x_frame_options,
        "X-Content-Type-Options": cfg.x_content_type_options,
        "X-XSS-Protection": cfg.x_xss_protection,
        "Content-Security-Policy": cfg.content_security_policy,
        "Strict-Transport-Security": cfg.strict_transport_security,
        "Referrer-Policy": cfg.referrer_policy,
        "Permissions-Policy": cfg.permissions_policy,
        "Cross-Origin-Opener-Policy": cfg.cross_origin_opener_policy,
        "Cross-Origin-Resource-Policy": cfg.cross_origin_resource_policy,
    }
    
    # Add optional headers
    if cfg.cache_control:
        headers["Cache-Control"] = cfg.cache_control
    
    if cfg.cross_origin_embedder_policy:
        headers["Cross-Origin-Embedder-Policy"] = cfg.cross_origin_embedder_policy
    
    return headers


def get_api_security_headers() -> dict[str, str]:
    """Get security headers specifically for API responses."""
    return {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Cache-Control": "no-store, no-cache, must-revalidate, private",
        "Pragma": "no-cache",
        "Expires": "0",
        "Cross-Origin-Resource-Policy": "same-origin",
    }


def get_static_asset_headers() -> dict[str, str]:
    """Get security headers for static assets (CSS, JS, images)."""
    return {
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "public, max-age=31536000, immutable",
        "Cross-Origin-Resource-Policy": "cross-origin",
    }


def build_csp_header(
    default_src: str = "'self'",
    script_src: Optional[str] = None,
    style_src: Optional[str] = None,
    img_src: Optional[str] = None,
    font_src: Optional[str] = None,
    connect_src: Optional[str] = None,
    frame_src: Optional[str] = None,
    frame_ancestors: str = "'none'",
    object_src: str = "'none'",
    base_uri: str = "'self'",
    form_action: str = "'self'",
    upgrade_insecure_requests: bool = True,
    report_uri: Optional[str] = None,
) -> str:
    """
    Build a Content-Security-Policy header value.
    
    Args:
        Various CSP directives
        
    Returns:
        CSP header value string
    """
    directives = [
        f"default-src {default_src}",
        f"script-src {script_src or default_src}",
        f"style-src {style_src or default_src}",
        f"img-src {img_src or default_src}",
        f"font-src {font_src or default_src}",
        f"connect-src {connect_src or default_src}",
        f"frame-src {frame_src or "'none'"}",
        f"frame-ancestors {frame_ancestors}",
        f"object-src {object_src}",
        f"base-uri {base_uri}",
        f"form-action {form_action}",
    ]
    
    if upgrade_insecure_requests:
        directives.append("upgrade-insecure-requests")
    
    if report_uri:
        directives.append(f"report-uri {report_uri}")
    
    return "; ".join(directives)


class SecurityHeadersMiddleware:
    """
    ASGI Middleware to inject security headers.
    
    Usage:
        app = FastAPI()
        app.add_middleware(SecurityHeadersMiddleware)
    """
    
    def __init__(self, app, config: Optional[SecurityHeadersConfig] = None):
        self.app = app
        self.headers = get_security_headers(config)
    
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        
        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                
                # Add security headers
                for name, value in self.headers.items():
                    # Don't override existing headers
                    existing = [h for h in headers if h[0].decode().lower() == name.lower()]
                    if not existing:
                        headers.append((name.encode(), value.encode()))
                
                message["headers"] = headers
            
            await send(message)
        
        await self.app(scope, receive, send_wrapper)


# Utility functions for specific scenarios

def get_download_headers(filename: str, content_type: str = "application/octet-stream") -> dict[str, str]:
    """Get headers for file downloads."""
    return {
        "Content-Type": content_type,
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }


def get_cors_headers(
    origin: str = "*",
    methods: str = "GET, POST, PUT, DELETE, OPTIONS",
    headers: str = "Content-Type, Authorization",
    credentials: bool = False,
    max_age: int = 86400,
) -> dict[str, str]:
    """Get CORS headers."""
    cors = {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Methods": methods,
        "Access-Control-Allow-Headers": headers,
        "Access-Control-Max-Age": str(max_age),
    }
    
    if credentials:
        cors["Access-Control-Allow-Credentials"] = "true"
    
    return cors
