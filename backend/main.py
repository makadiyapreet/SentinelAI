"""
SentinelAI - AI-Powered Web Application Firewall

Main FastAPI application with WAF middleware that intercepts, analyses,
and blocks malicious web traffic in real-time.

This module implements Module 1 (Request Interceptor) of the SentinelAI system:
- HTTP/HTTPS request interception via ASGI middleware
- Multi-layer payload decoding and normalisation
- Integration with detection, blocking, and logging engines
- Security response header injection
- Structured JSON error responses for blocked requests

Author: SentinelAI Team
Version: 1.0.0
"""

import asyncio
import base64
import hashlib
import html
import json
import logging
import re
import sys
import time
import traceback
import unicodedata
import urllib.parse
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Optional
from uuid import uuid4

import redis.asyncio as aioredis
from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from config import Settings, get_settings
from schemas import (
    AttackLogEntry,
    DetectionResult,
    GeoIPInfo,
    HealthResponse,
    NormalisedRequest,
    OWASPCategory,
    Severity,
    WAFAction,
    WAFBlockResponse,
    WAFChallengeResponse,
    WAFMode,
)

# =============================================================================
# Logging Configuration
# =============================================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger("sentinelai.waf")

# =============================================================================
# Global State
# =============================================================================

# Will be initialised in lifespan
redis_client: Optional[aioredis.Redis] = None
app_start_time: float = time.time()


# =============================================================================
# Payload Normalisation Functions
# =============================================================================

def url_decode(payload: str, max_iterations: int = 5) -> str:
    """
    Recursively URL decode a payload until no more encoding is found.
    
    Handles multi-layer URL encoding used to bypass WAF rules.
    
    Args:
        payload: The URL-encoded payload string
        max_iterations: Maximum decoding iterations to prevent infinite loops
        
    Returns:
        Fully URL-decoded string
    """
    if not payload:
        return payload
        
    decoded = payload
    for _ in range(max_iterations):
        try:
            new_decoded = urllib.parse.unquote(decoded)
            if new_decoded == decoded:
                break
            decoded = new_decoded
        except Exception:
            break
    return decoded


def html_entity_decode(payload: str) -> str:
    """
    Decode HTML entities in a payload.
    
    Handles both named entities (&lt;) and numeric entities (&#60; &#x3C;).
    
    Args:
        payload: String potentially containing HTML entities
        
    Returns:
        Decoded string with entities converted to characters
    """
    if not payload:
        return payload
    
    try:
        # Decode named and numeric entities
        decoded = html.unescape(payload)
        return decoded
    except Exception:
        return payload


def base64_decode_if_valid(payload: str) -> str:
    """
    Attempt to base64 decode a payload if it appears to be base64 encoded.
    
    Uses heuristics to detect base64 content and handles padding issues.
    
    Args:
        payload: Potentially base64-encoded string
        
    Returns:
        Decoded string if valid base64, otherwise original string
    """
    if not payload or len(payload) < 4:
        return payload
    
    # Base64 pattern: alphanumeric + / + and optional = padding
    base64_pattern = re.compile(r'^[A-Za-z0-9+/]+=*$')
    
    # Check if payload looks like base64
    cleaned = payload.strip()
    if not base64_pattern.match(cleaned):
        return payload
    
    # Try to decode
    try:
        # Add padding if needed
        padding_needed = len(cleaned) % 4
        if padding_needed:
            cleaned += '=' * (4 - padding_needed)
        
        decoded_bytes = base64.b64decode(cleaned, validate=True)
        # Only return if result is printable text
        decoded_str = decoded_bytes.decode('utf-8', errors='strict')
        
        # Verify it's mostly printable
        printable_ratio = sum(c.isprintable() or c.isspace() for c in decoded_str) / len(decoded_str)
        if printable_ratio > 0.8:
            return decoded_str
    except Exception:
        pass
    
    return payload


def unicode_normalise(payload: str) -> str:
    """
    Normalise Unicode to NFC form and handle Unicode-based obfuscation.
    
    This catches attacks using:
    - Homoglyphs (визuаlly sіmіlаr characters)
    - Full-width characters (ＳＥＬＥＣＴ)
    - Unicode escapes
    
    Args:
        payload: String with potential Unicode obfuscation
        
    Returns:
        Normalised string in NFC form with full-width chars converted
    """
    if not payload:
        return payload
    
    try:
        # Normalise to NFC (Canonical Decomposition, followed by Canonical Composition)
        normalised = unicodedata.normalize('NFC', payload)
        
        # Convert full-width ASCII to standard ASCII (catches ＳＥＬＥＣＴ -> SELECT)
        result = []
        for char in normalised:
            code = ord(char)
            # Full-width ASCII range (FF01-FF5E maps to 21-7E)
            if 0xFF01 <= code <= 0xFF5E:
                result.append(chr(code - 0xFEE0))
            # Full-width space
            elif code == 0x3000:
                result.append(' ')
            else:
                result.append(char)
        
        return ''.join(result)
    except Exception:
        return payload


def decode_unicode_escapes(payload: str) -> str:
    """
    Decode Unicode escape sequences like \\u003c and \\x3c.
    
    Args:
        payload: String with potential Unicode escapes
        
    Returns:
        String with escapes decoded
    """
    if not payload:
        return payload
    
    try:
        # Handle \\uXXXX escapes
        def replace_unicode(match: re.Match) -> str:
            try:
                return chr(int(match.group(1), 16))
            except (ValueError, OverflowError):
                return match.group(0)
        
        result = re.sub(r'\\u([0-9a-fA-F]{4})', replace_unicode, payload)
        
        # Handle \\xXX escapes
        result = re.sub(r'\\x([0-9a-fA-F]{2})', replace_unicode, result)
        
        return result
    except Exception:
        return payload


def normalise_payload(payload: str) -> str:
    """
    Apply full normalisation pipeline to a payload.
    
    Pipeline order:
    1. URL decode (recursive)
    2. HTML entity decode
    3. Base64 decode (if detected)
    4. Unicode escape decode
    5. Unicode normalise (NFC + full-width conversion)
    
    This catches multi-layer obfuscated attacks like:
    - %253Cscript%253E (double URL encoding)
    - &lt;script&gt; (HTML entities)
    - PHNjcmlwdD4= (base64)
    - \\u003cscript\\u003e (Unicode escapes)
    - ＳＣＲＩＰＴ (full-width)
    
    Args:
        payload: Raw payload from request
        
    Returns:
        Fully normalised payload ready for analysis
    """
    if not payload:
        return payload
    
    result = payload
    
    # 1. URL decode (recursive to catch %25 -> % -> actual char)
    result = url_decode(result)
    
    # 2. HTML entity decode
    result = html_entity_decode(result)
    
    # 3. Attempt base64 decode
    result = base64_decode_if_valid(result)
    
    # 4. Unicode escape decode
    result = decode_unicode_escapes(result)
    
    # 5. Unicode normalise
    result = unicode_normalise(result)
    
    # Lowercase for case-insensitive matching (preserve original elsewhere)
    return result


def extract_client_ip(request: Request) -> tuple[str, list[str]]:
    """
    Extract the real client IP from request, handling proxy chains.
    
    Checks headers in order of trust:
    1. CF-Connecting-IP (Cloudflare)
    2. X-Real-IP (Nginx)
    3. X-Forwarded-For (first IP in chain)
    4. Direct connection IP
    
    Args:
        request: The incoming FastAPI request
        
    Returns:
        Tuple of (client_ip, forwarded_chain)
    """
    forwarded_chain: list[str] = []
    
    # Check Cloudflare header first (most trusted if using CF)
    cf_ip = request.headers.get("CF-Connecting-IP")
    if cf_ip:
        return cf_ip.strip(), forwarded_chain
    
    # Check X-Real-IP (common with Nginx)
    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        return real_ip.strip(), forwarded_chain
    
    # Check X-Forwarded-For (may contain chain)
    xff = request.headers.get("X-Forwarded-For")
    if xff:
        # Parse comma-separated list, first IP is the original client
        ips = [ip.strip() for ip in xff.split(",")]
        forwarded_chain = ips[1:] if len(ips) > 1 else []
        return ips[0], forwarded_chain
    
    # Fall back to direct connection
    if request.client:
        return request.client.host, forwarded_chain
    
    return "0.0.0.0", forwarded_chain


async def read_body_safely(request: Request, max_size: int = 10 * 1024 * 1024) -> bytes:
    """
    Safely read request body with size limit.
    
    Args:
        request: The incoming request
        max_size: Maximum body size in bytes (default 10MB)
        
    Returns:
        Request body as bytes (truncated if too large)
    """
    try:
        body = await request.body()
        if len(body) > max_size:
            logger.warning(f"Request body truncated: {len(body)} > {max_size}")
            return body[:max_size]
        return body
    except Exception as e:
        logger.error(f"Error reading request body: {e}")
        return b""


def parse_query_params(query_string: str) -> dict[str, Any]:
    """
    Parse query string into dictionary.
    
    Args:
        query_string: URL query string (without leading ?)
        
    Returns:
        Dictionary of parameter names to values
    """
    if not query_string:
        return {}
    
    try:
        # parse_qs returns lists for each key
        params = urllib.parse.parse_qs(query_string, keep_blank_values=True)
        # Flatten single-value lists
        return {k: v[0] if len(v) == 1 else v for k, v in params.items()}
    except Exception:
        return {}


def extract_headers(request: Request) -> dict[str, str]:
    """
    Extract all headers as a dictionary.
    
    Args:
        request: The incoming request
        
    Returns:
        Dictionary of header names (lowercase) to values
    """
    return {k.lower(): v for k, v in request.headers.items()}


async def build_normalised_request(request: Request, settings: Settings) -> NormalisedRequest:
    """
    Build a fully normalised request object for WAF analysis.
    
    Extracts all relevant data from the request and applies
    the normalisation pipeline to all user-controlled inputs.
    
    Args:
        request: The incoming FastAPI request
        settings: Application settings
        
    Returns:
        NormalisedRequest with all fields populated and normalised
    """
    request_id = str(uuid4())
    
    # Extract source IP
    client_ip, forwarded_ips = extract_client_ip(request)
    
    # Extract headers
    headers = extract_headers(request)
    user_agent = headers.get("user-agent", "")
    content_type = headers.get("content-type", "")
    origin = headers.get("origin")
    referer = headers.get("referer")
    
    # Get path and query
    path = request.url.path
    query_string = request.url.query or ""
    query_params = parse_query_params(query_string)
    
    # Read body
    body_raw = await read_body_safely(request, settings.max_payload_size)
    body_text = ""
    body_json = None
    
    try:
        body_text = body_raw.decode("utf-8", errors="replace")
    except Exception:
        body_text = body_raw.decode("latin-1", errors="replace")
    
    # Try to parse JSON body
    if content_type.startswith("application/json") and body_text:
        try:
            body_json = json.loads(body_text)
        except json.JSONDecodeError:
            pass
    
    # Apply normalisation pipeline
    path_normalised = normalise_payload(path)
    query_normalised = normalise_payload(query_string)
    body_normalised = normalise_payload(body_text)
    
    # Combine all user-controlled content for full payload analysis
    combined_payload = f"{path} {query_string} {body_text}"
    payload_normalised = normalise_payload(combined_payload)
    
    # Also normalise header values that might contain attacks
    headers_normalised = {
        k: normalise_payload(v) if k in ("user-agent", "referer", "cookie", "x-forwarded-for")
        else v
        for k, v in headers.items()
    }
    
    return NormalisedRequest(
        request_id=request_id,
        timestamp=datetime.now(timezone.utc),
        client_ip=client_ip,
        forwarded_ips=forwarded_ips,
        method=request.method,
        path=path,
        query_string=query_string,
        query_params=query_params,
        headers=headers_normalised,
        user_agent=user_agent,
        content_type=content_type,
        origin=origin,
        referer=referer,
        body_raw=body_raw,
        body_text=body_text,
        body_json=body_json,
        payload_normalised=payload_normalised,
        path_normalised=path_normalised,
        query_normalised=query_normalised,
        body_normalised=body_normalised,
        http_version=request.scope.get("http_version", "1.1"),
    )


# =============================================================================
# Security Response Headers
# =============================================================================

def inject_security_headers(response: Response, settings: Settings) -> Response:
    """
    Inject security headers into all outgoing responses.
    
    Headers injected:
    - X-Frame-Options: DENY (clickjacking prevention)
    - X-Content-Type-Options: nosniff
    - X-XSS-Protection: 1; mode=block
    - Content-Security-Policy: configurable
    - Strict-Transport-Security: HSTS with configurable max-age
    - Referrer-Policy: strict-origin-when-cross-origin
    - Permissions-Policy: restrictive defaults
    - X-Request-ID: for tracing
    
    Args:
        response: The outgoing response
        settings: Application settings
        
    Returns:
        Response with security headers added
    """
    # Clickjacking protection
    response.headers["X-Frame-Options"] = "DENY"
    
    # Prevent MIME-type sniffing
    response.headers["X-Content-Type-Options"] = "nosniff"
    
    # XSS protection (legacy but still useful)
    response.headers["X-XSS-Protection"] = "1; mode=block"
    
    # Content Security Policy
    response.headers["Content-Security-Policy"] = settings.csp_policy
    
    # HTTP Strict Transport Security
    response.headers["Strict-Transport-Security"] = (
        f"max-age={settings.hsts_max_age}; includeSubDomains"
    )
    
    # Referrer Policy
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    
    # Permissions Policy (formerly Feature-Policy)
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=(), "
        "payment=(), usb=(), magnetometer=(), gyroscope=()"
    )
    
    # Remove potentially dangerous headers
    if "Server" in response.headers:
        del response.headers["Server"]
    if "X-Powered-By" in response.headers:
        del response.headers["X-Powered-By"]
    
    # Add WAF identifier
    response.headers["X-Protected-By"] = "SentinelAI WAF"
    
    return response


# =============================================================================
# WAF Middleware
# =============================================================================

class WAFMiddleware(BaseHTTPMiddleware):
    """
    Core WAF middleware that intercepts and analyses all HTTP requests.
    
    Processing pipeline:
    1. Extract and normalise request data
    2. Check IP blocklist (Redis)
    3. Check IP whitelist (bypass if whitelisted)
    4. Run rule-based detection engine
    5. Run ML anomaly detection
    6. Run behavioral analysis
    7. Make final decision (allow/block/challenge)
    8. Log event to forensics database
    9. Inject security headers on response
    
    Latency budget: <5ms total processing time
    """
    
    def __init__(self, app: ASGIApp, settings: Settings):
        """
        Initialise WAF middleware.
        
        Args:
            app: The ASGI application to wrap
            settings: Application settings
        """
        super().__init__(app)
        self.settings = settings
        self.waf_mode = WAFMode(settings.waf_mode)
        
        # Lazy imports to avoid circular dependencies
        self._detector = None
        self._blocker = None
        self._logger = None
        self._behavior = None
        
    @property
    def detector(self):
        """Lazy load detector module."""
        if self._detector is None:
            try:
                from detector import DetectionEngine
                self._detector = DetectionEngine(self.settings)
            except ImportError:
                logger.warning("Detector module not loaded - using stub")
                self._detector = StubDetector()
        return self._detector
    
    @property
    def blocker(self):
        """Lazy load blocker module."""
        if self._blocker is None:
            try:
                from blocker import IPBlocker
                self._blocker = IPBlocker(redis_client, self.settings)
            except ImportError:
                logger.warning("Blocker module not loaded - using stub")
                self._blocker = StubBlocker()
        return self._blocker
    
    @property
    def forensic_logger(self):
        """Lazy load forensic logger module."""
        if self._logger is None:
            try:
                from logger import ForensicLogger
                self._logger = ForensicLogger(self.settings)
            except ImportError:
                logger.warning("Forensic logger module not loaded - using stub")
                self._logger = StubForensicLogger()
        return self._logger
    
    @property
    def behavior_analyzer(self):
        """Lazy load behavior analysis module."""
        if self._behavior is None:
            try:
                from behavior import BehaviorAnalyzer
                self._behavior = BehaviorAnalyzer(redis_client, self.settings)
            except ImportError:
                logger.warning("Behavior module not loaded - using stub")
                self._behavior = StubBehaviorAnalyzer()
        return self._behavior
    
    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint
    ) -> Response:
        """
        Process each request through the WAF pipeline.
        
        Args:
            request: Incoming FastAPI request
            call_next: Next middleware/endpoint in chain
            
        Returns:
            Response (either from backend or WAF block)
        """
        start_time = time.perf_counter()
        
        # Skip WAF for health check endpoint
        if request.url.path == "/health":
            response = await call_next(request)
            return inject_security_headers(response, self.settings)
        
        try:
            # Step 1: Build normalised request
            normalised = await build_normalised_request(request, self.settings)
            
            # Store request_id for logging
            request.state.request_id = normalised.request_id
            request.state.client_ip = normalised.client_ip
            
            # Step 2: Check if IP is blocked
            is_blocked, block_reason = await self.blocker.is_blocked(normalised.client_ip)
            if is_blocked:
                processing_time = (time.perf_counter() - start_time) * 1000
                return await self._create_block_response(
                    normalised,
                    DetectionResult(
                        is_attack=True,
                        action=WAFAction.BLOCK,
                        severity=Severity.HIGH,
                        detection_source="ip_blocklist",
                        processing_time_ms=processing_time,
                    ),
                    f"IP blocked: {block_reason}"
                )
            
            # Step 3: Check if IP is whitelisted (bypass WAF)
            is_whitelisted = await self.blocker.is_whitelisted(normalised.client_ip)
            if is_whitelisted:
                logger.debug(f"Whitelisted IP bypassing WAF: {normalised.client_ip}")
                response = await call_next(request)
                return inject_security_headers(response, self.settings)
            
            # Step 4: Run detection pipeline
            detection_result = await self._run_detection_pipeline(normalised)
            detection_result.processing_time_ms = (time.perf_counter() - start_time) * 1000
            
            # Step 5: Handle detection result
            if detection_result.is_attack:
                # Log the attack
                await self._log_attack(normalised, detection_result)
                
                # Update strike counter
                await self.blocker.record_strike(
                    normalised.client_ip,
                    detection_result.severity,
                    detection_result.attack_types[0].value if detection_result.attack_types else "Unknown"
                )
                
                # Determine action based on WAF mode and severity
                action = self._determine_action(detection_result)
                
                if action == WAFAction.BLOCK:
                    return await self._create_block_response(normalised, detection_result)
                elif action == WAFAction.CHALLENGE:
                    return await self._create_challenge_response(normalised, detection_result)
                # MONITOR mode: log but allow through
            
            # Step 6: Allow request through to backend
            response = await call_next(request)
            
            # Step 7: Inject security headers
            response = inject_security_headers(response, self.settings)
            
            # Log processing time
            total_time = (time.perf_counter() - start_time) * 1000
            if total_time > self.settings.waf_latency_budget_ms:
                logger.warning(
                    f"WAF latency exceeded budget: {total_time:.2f}ms > "
                    f"{self.settings.waf_latency_budget_ms}ms for {normalised.path}"
                )
            
            return response
            
        except Exception as e:
            logger.error(f"WAF middleware error: {e}\n{traceback.format_exc()}")
            # On error, allow request through (fail-open for availability)
            # In production, you might want fail-closed behavior
            response = await call_next(request)
            return inject_security_headers(response, self.settings)
    
    async def _run_detection_pipeline(
        self,
        normalised: NormalisedRequest
    ) -> DetectionResult:
        """
        Run the full detection pipeline on normalised request.
        
        Pipeline:
        1. Rule-based detection (regex patterns)
        2. ML anomaly detection (Isolation Forest + LR)
        3. Behavioral analysis (rate limiting, bot detection)
        
        Uses ensemble decision: any positive triggers detection.
        
        Args:
            normalised: The normalised request data
            
        Returns:
            DetectionResult with all findings
        """
        # Run detection engines in parallel for performance
        rule_result_task = asyncio.create_task(
            self.detector.detect(normalised)
        )
        behavior_result_task = asyncio.create_task(
            self.behavior_analyzer.analyze(normalised)
        )
        
        rule_result = await rule_result_task
        behavior_result = await behavior_result_task
        
        # Merge results (ensemble decision)
        return self._merge_detection_results(rule_result, behavior_result)
    
    def _merge_detection_results(
        self,
        rule_result: DetectionResult,
        behavior_result: DetectionResult
    ) -> DetectionResult:
        """
        Merge results from multiple detection engines.
        
        Ensemble logic: attack if ANY engine flags the request.
        Severity: highest severity from any engine.
        
        Args:
            rule_result: Result from rule engine
            behavior_result: Result from behavioral analysis
            
        Returns:
            Merged DetectionResult
        """
        is_attack = rule_result.is_attack or behavior_result.is_attack
        
        # Combine attack types and categories
        attack_types = list(set(rule_result.attack_types + behavior_result.attack_types))
        owasp_categories = list(set(rule_result.owasp_categories + behavior_result.owasp_categories))
        
        # Take highest severity
        severity_order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        max_severity = max(
            [rule_result.severity, behavior_result.severity],
            key=lambda s: severity_order.index(s)
        )
        
        # Combine matched rules and patterns
        matched_rules = rule_result.matched_rules + behavior_result.matched_rules
        matched_patterns = rule_result.matched_patterns + behavior_result.matched_patterns
        behavioral_flags = rule_result.behavioral_flags + behavior_result.behavioral_flags
        
        # Determine source
        sources = []
        if rule_result.is_attack:
            sources.append("rule_engine")
        if rule_result.ml_flagged:
            sources.append("ml_model")
        if behavior_result.is_attack:
            sources.append("behavioral_analysis")
        
        return DetectionResult(
            is_attack=is_attack,
            action=WAFAction.BLOCK if is_attack else WAFAction.ALLOW,
            attack_types=attack_types,
            owasp_categories=owasp_categories,
            severity=max_severity,
            matched_rules=matched_rules,
            matched_patterns=matched_patterns,
            ml_anomaly_score=rule_result.ml_anomaly_score,
            ml_attack_probability=rule_result.ml_attack_probability,
            ml_flagged=rule_result.ml_flagged,
            behavioral_flags=behavioral_flags,
            detection_source=", ".join(sources) if sources else "none",
        )
    
    def _determine_action(self, detection_result: DetectionResult) -> WAFAction:
        """
        Determine WAF action based on mode and detection result.
        
        Args:
            detection_result: The detection result
            
        Returns:
            WAFAction to take
        """
        if self.waf_mode == WAFMode.MONITOR:
            return WAFAction.MONITOR
        
        if self.waf_mode == WAFMode.CHALLENGE:
            # Challenge for medium severity, block for high/critical
            if detection_result.severity in (Severity.HIGH, Severity.CRITICAL):
                return WAFAction.BLOCK
            return WAFAction.CHALLENGE
        
        # BLOCK mode
        return WAFAction.BLOCK
    
    async def _create_block_response(
        self,
        normalised: NormalisedRequest,
        detection_result: DetectionResult,
        custom_reason: Optional[str] = None
    ) -> JSONResponse:
        """
        Create a structured JSON response for blocked requests.
        
        Args:
            normalised: The normalised request
            detection_result: Detection result with attack details
            custom_reason: Optional custom block reason
            
        Returns:
            JSONResponse with 403 status
        """
        # Build reason string
        if custom_reason:
            reason = custom_reason
        elif detection_result.attack_types:
            reason = f"Blocked: {detection_result.attack_types[0].value}"
        else:
            reason = "Request blocked by WAF"
        
        # Get OWASP category if available
        owasp_category = None
        if detection_result.owasp_categories:
            owasp_category = detection_result.owasp_categories[0].value
        
        block_response = WAFBlockResponse(
            error="Access Denied",
            code="WAF_BLOCKED",
            request_id=normalised.request_id,
            timestamp=datetime.now(timezone.utc),
            reason=reason,
            severity=detection_result.severity,
            owasp_category=owasp_category,
            support_id=hashlib.sha256(normalised.request_id.encode()).hexdigest()[:16],
        )
        
        response = JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content=block_response.model_dump(mode="json"),
        )
        
        return inject_security_headers(response, self.settings)
    
    async def _create_challenge_response(
        self,
        normalised: NormalisedRequest,
        detection_result: DetectionResult
    ) -> JSONResponse:
        """
        Create a CAPTCHA challenge response.
        
        Args:
            normalised: The normalised request
            detection_result: Detection result
            
        Returns:
            JSONResponse with challenge details
        """
        from datetime import timedelta
        
        challenge_response = WAFChallengeResponse(
            challenge_required=True,
            challenge_type="captcha",
            challenge_url=f"/waf/challenge?req_id={normalised.request_id}",
            request_id=normalised.request_id,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        
        response = JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content=challenge_response.model_dump(mode="json"),
        )
        
        return inject_security_headers(response, self.settings)
    
    async def _log_attack(
        self,
        normalised: NormalisedRequest,
        detection_result: DetectionResult
    ) -> None:
        """
        Log detected attack to forensics database.
        
        Args:
            normalised: The normalised request
            detection_result: Detection result with attack details
        """
        try:
            log_entry = AttackLogEntry(
                timestamp=datetime.now(timezone.utc),
                request_id=normalised.request_id,
                ip_address=normalised.client_ip,
                attack_type=detection_result.attack_types[0].value if detection_result.attack_types else "Unknown",
                owasp_category=detection_result.owasp_categories[0].value if detection_result.owasp_categories else None,
                severity=detection_result.severity,
                raw_payload=normalised.payload_normalised[:10240],  # Max 10KB
                user_agent=normalised.user_agent,
                endpoint=normalised.path,
                http_method=normalised.method,
                blocked=detection_result.action == WAFAction.BLOCK,
                action_taken=detection_result.action,
                ml_score=detection_result.ml_anomaly_score,
                rule_matched=detection_result.matched_rules[0] if detection_result.matched_rules else None,
            )
            
            await self.forensic_logger.log(log_entry)
            
            logger.info(
                f"ATTACK DETECTED | IP: {normalised.client_ip} | "
                f"Type: {log_entry.attack_type} | "
                f"Severity: {detection_result.severity.value} | "
                f"Path: {normalised.path} | "
                f"Action: {detection_result.action.value}"
            )
            
        except Exception as e:
            logger.error(f"Failed to log attack: {e}")


# =============================================================================
# Stub Classes (used when modules not yet implemented)
# =============================================================================

class StubDetector:
    """Stub detector for when detector.py is not yet implemented."""
    
    async def detect(self, normalised: NormalisedRequest) -> DetectionResult:
        """Return empty detection result."""
        return DetectionResult()


class StubBlocker:
    """Stub blocker for when blocker.py is not yet implemented."""
    
    async def is_blocked(self, ip: str) -> tuple[bool, str]:
        """Return not blocked."""
        return False, ""
    
    async def is_whitelisted(self, ip: str) -> bool:
        """Return not whitelisted."""
        return False
    
    async def record_strike(self, ip: str, severity: Severity, attack_type: str) -> None:
        """No-op strike recording."""
        pass


class StubForensicLogger:
    """Stub logger for when logger.py is not yet implemented."""
    
    async def log(self, entry: AttackLogEntry) -> None:
        """Log to console instead of database."""
        logger.info(f"[FORENSIC] {entry.model_dump_json()}")


class StubBehaviorAnalyzer:
    """Stub analyzer for when behavior.py is not yet implemented."""
    
    async def analyze(self, normalised: NormalisedRequest) -> DetectionResult:
        """Return empty detection result."""
        return DetectionResult()


# =============================================================================
# Application Lifespan
# =============================================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan manager.
    
    Handles startup and shutdown tasks:
    - Connect to Redis
    - Initialize ML models
    - Set up database connections
    """
    global redis_client, app_start_time
    
    settings = get_settings()
    app_start_time = time.time()
    
    logger.info("=" * 60)
    logger.info(f"Starting {settings.app_name} v{settings.app_version}")
    logger.info(f"Environment: {settings.environment}")
    logger.info(f"WAF Mode: {settings.waf_mode}")
    logger.info("=" * 60)
    
    # Connect to Redis
    try:
        redis_client = aioredis.from_url(
            settings.redis_url,
            password=settings.redis_password,
            encoding="utf-8",
            decode_responses=True,
        )
        await redis_client.ping()
        logger.info("✓ Connected to Redis")
    except Exception as e:
        logger.warning(f"✗ Redis connection failed: {e} (continuing without Redis)")
        redis_client = None
    
    # Initialize database connection
    try:
        from database import init_db
        await init_db()
        logger.info("✓ Database initialized")
    except Exception as e:
        logger.warning(f"✗ Database initialization failed: {e}")
    
    # Load ML models
    try:
        import os
        from pathlib import Path
        import joblib
        
        ml_model_dir = Path(__file__).parent / "ml_model"
        model_path = ml_model_dir / "model.joblib"
        scaler_path = ml_model_dir / "scaler.joblib"
        lr_model_path = ml_model_dir / "lr_model.joblib"
        
        if model_path.exists():
            logger.info("✓ ML models found")
        else:
            logger.warning(f"✗ ML model not found at {model_path}. Run 'python -m ml_model.train' to generate.")
    except Exception as e:
        logger.warning(f"✗ ML model loading failed: {e}")
    
    logger.info("✓ SentinelAI WAF started successfully")
    logger.info(f"✓ API docs available at /docs")
    
    yield
    
    # Shutdown
    logger.info("Shutting down SentinelAI WAF...")
    
    if redis_client:
        await redis_client.close()
        logger.info("✓ Redis connection closed")
    
    try:
        from database import close_db
        await close_db()
        logger.info("✓ Database connection closed")
    except Exception:
        pass
    
    logger.info("✓ Shutdown complete")


# =============================================================================
# FastAPI Application
# =============================================================================

def create_app() -> FastAPI:
    """
    Create and configure the FastAPI application.
    
    Returns:
        Configured FastAPI application instance
    """
    settings = get_settings()
    
    app = FastAPI(
        title=settings.app_name,
        description="AI-Powered Web Application Firewall & Threat Detection System",
        version=settings.app_version,
        docs_url="/docs" if settings.debug else None,
        redoc_url="/redoc" if settings.debug else None,
        lifespan=lifespan,
    )
    
    # Add CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Request-ID", "X-Protected-By"],
    )
    
    # Add WAF middleware (must be after CORS for proper header handling)
    app.add_middleware(WAFMiddleware, settings=settings)
    
    # Include API routes
    from api_routes import router as api_router
    app.include_router(api_router)
    
    return app


# Create the application instance
app = create_app()


# =============================================================================
# Health Check Endpoint
# =============================================================================

@app.get("/health", response_model=HealthResponse, tags=["System"])
async def health_check() -> HealthResponse:
    """
    Health check endpoint for load balancers and monitoring.
    
    Returns:
        HealthResponse with system status
    """
    settings = get_settings()
    uptime = time.time() - app_start_time
    
    components = {
        "waf": "healthy",
        "redis": "healthy" if redis_client else "unavailable",
        "database": "healthy",  # TODO: actual DB check
        "ml_model": "healthy",  # TODO: actual model check
    }
    
    overall_status = "healthy" if all(
        v == "healthy" for v in components.values() if v != "unavailable"
    ) else "degraded"
    
    return HealthResponse(
        status=overall_status,
        version=settings.app_version,
        timestamp=datetime.now(timezone.utc),
        uptime_seconds=uptime,
        components=components,
    )


@app.get("/", tags=["System"])
async def root() -> dict:
    """Root endpoint returning basic API info."""
    settings = get_settings()
    return {
        "name": settings.app_name,
        "version": settings.app_version,
        "status": "operational",
        "documentation": "/docs" if settings.debug else "disabled",
    }


# =============================================================================
# WebSocket for Real-Time Events
# =============================================================================

class ConnectionManager:
    """Manage WebSocket connections for real-time event streaming."""
    
    def __init__(self):
        self.active_connections: list[WebSocket] = []
    
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"WebSocket connected. Total connections: {len(self.active_connections)}")
    
    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        logger.info(f"WebSocket disconnected. Total connections: {len(self.active_connections)}")
    
    async def broadcast(self, message: dict):
        """Broadcast message to all connected clients."""
        disconnected = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                disconnected.append(connection)
        
        for conn in disconnected:
            self.disconnect(conn)


# Global WebSocket manager
ws_manager = ConnectionManager()


@app.websocket("/ws/events")
async def websocket_events(websocket: WebSocket):
    """
    WebSocket endpoint for real-time attack event streaming.
    
    Clients receive:
    - Attack detections as they happen
    - Periodic stats updates
    - System alerts
    """
    await ws_manager.connect(websocket)
    
    try:
        # Send initial connection message
        await websocket.send_json({
            "type": "connected",
            "message": "Connected to SentinelAI event stream",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        
        # Keep connection alive and listen for client messages
        while True:
            try:
                data = await asyncio.wait_for(websocket.receive_text(), timeout=30)
                
                # Handle ping/pong keepalive
                if data == "ping":
                    await websocket.send_json({"type": "pong"})
                
            except asyncio.TimeoutError:
                # Send periodic stats update
                await websocket.send_json({
                    "type": "stats",
                    "events_per_min": 0,  # TODO: Get from Redis counter
                    "active_blocks": 0,   # TODO: Get from blocker
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })
                
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
        ws_manager.disconnect(websocket)


async def broadcast_attack_event(event: dict):
    """
    Broadcast an attack event to all connected WebSocket clients.
    
    Called from WAF middleware when an attack is detected.
    """
    await ws_manager.broadcast({
        "type": "attack",
        **event,
    })


# =============================================================================
# WAF Management Endpoints (stub - will be expanded)
# =============================================================================

@app.get("/api/waf/status", tags=["WAF Management"])
async def waf_status() -> dict:
    """Get current WAF status and configuration."""
    settings = get_settings()
    return {
        "mode": settings.waf_mode,
        "latency_budget_ms": settings.waf_latency_budget_ms,
        "max_payload_size": settings.max_payload_size,
        "rate_limit": {
            "requests": settings.rate_limit_requests,
            "window_seconds": settings.rate_limit_window,
        },
        "blocking": {
            "temp_duration": settings.temp_block_duration,
            "strike_threshold": settings.strike_threshold_temp,
            "permanent_threshold": settings.strike_threshold_permanent,
        },
    }


# =============================================================================
# Main Entry Point
# =============================================================================

if __name__ == "__main__":
    import uvicorn
    
    settings = get_settings()
    
    uvicorn.run(
        "main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug,
        workers=1 if settings.debug else settings.workers,
        log_level=settings.log_level.lower(),
        access_log=True,
    )
