"""
SentinelAI Pydantic Schemas

Request/response schemas for API endpoints and internal data structures.
All schemas use Pydantic v2 with strict validation.
"""

from datetime import datetime
from enum import Enum
from typing import Any, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


# =============================================================================
# Enums
# =============================================================================

class Severity(str, Enum):
    """Attack severity levels."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class WAFMode(str, Enum):
    """WAF operation modes."""
    BLOCK = "BLOCK"
    MONITOR = "MONITOR"
    CHALLENGE = "CHALLENGE"


class WAFAction(str, Enum):
    """WAF decision actions."""
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    CHALLENGE = "CHALLENGE"
    MONITOR = "MONITOR"


class OWASPCategory(str, Enum):
    """OWASP Top 10 (2021) categories."""
    A01_BROKEN_ACCESS_CONTROL = "A01:2021-Broken Access Control"
    A02_CRYPTOGRAPHIC_FAILURES = "A02:2021-Cryptographic Failures"
    A03_INJECTION = "A03:2021-Injection"
    A04_INSECURE_DESIGN = "A04:2021-Insecure Design"
    A05_SECURITY_MISCONFIGURATION = "A05:2021-Security Misconfiguration"
    A06_VULNERABLE_COMPONENTS = "A06:2021-Vulnerable and Outdated Components"
    A07_AUTH_FAILURES = "A07:2021-Identification and Authentication Failures"
    A08_SOFTWARE_INTEGRITY = "A08:2021-Software and Data Integrity Failures"
    A09_LOGGING_FAILURES = "A09:2021-Security Logging and Monitoring Failures"
    A10_SSRF = "A10:2021-Server-Side Request Forgery"
    XSS = "XSS (Cross-Site Scripting)"
    FILE_INCLUSION = "File Inclusion"
    CSRF = "CSRF"
    CLICKJACKING = "Clickjacking"
    BOT_DETECTION = "Bot Detection"
    BRUTE_FORCE = "Brute Force"
    HONEYPOT = "Honeypot Access"


class AttackType(str, Enum):
    """Types of detected attacks."""
    SQL_INJECTION = "SQL Injection"
    XSS = "XSS"
    COMMAND_INJECTION = "Command Injection"
    PATH_TRAVERSAL = "Path Traversal"
    SSRF = "SSRF"
    LDAP_INJECTION = "LDAP Injection"
    XPATH_INJECTION = "XPath Injection"
    NOSQL_INJECTION = "NoSQL Injection"
    FILE_INCLUSION = "File Inclusion"
    SENSITIVE_DATA_EXPOSURE = "Sensitive Data Exposure"
    SECURITY_MISCONFIGURATION = "Security Misconfiguration"
    JWT_ATTACK = "JWT Attack"
    BOLA_IDOR = "BOLA/IDOR"
    BRUTE_FORCE = "Brute Force"
    CREDENTIAL_STUFFING = "Credential Stuffing"
    BOT_ACTIVITY = "Bot Activity"
    SCRAPING = "Scraping"
    SLOWLORIS = "Slowloris"
    SESSION_FIXATION = "Session Fixation"
    BAD_USER_AGENT = "Bad User Agent"
    MALICIOUS_FILE_UPLOAD = "Malicious File Upload"
    HONEYPOT_ACCESS = "Honeypot Access"
    RATE_LIMIT_EXCEEDED = "Rate Limit Exceeded"
    KNOWN_MALICIOUS_IP = "Known Malicious IP"
    ML_ANOMALY = "ML Anomaly"
    VIRTUAL_PATCH = "Virtual Patch Match"


class BlockType(str, Enum):
    """Types of IP blocks."""
    TEMPORARY = "TEMPORARY"
    MEDIUM = "MEDIUM"
    LONG = "LONG"
    PERMANENT = "PERMANENT"


# =============================================================================
# Request Data Schemas
# =============================================================================

class NormalisedRequest(BaseModel):
    """
    Normalised and decoded request data for WAF analysis.
    
    All payloads are URL decoded, HTML entity decoded, base64 decoded,
    and Unicode normalised before analysis.
    """
    
    model_config = ConfigDict(str_strip_whitespace=True)
    
    # Request identification
    request_id: str = Field(..., description="Unique request identifier")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    
    # Source information
    client_ip: str = Field(..., description="Client IP address")
    forwarded_ips: list[str] = Field(default_factory=list, description="X-Forwarded-For chain")
    
    # HTTP request data
    method: str = Field(..., description="HTTP method")
    path: str = Field(..., description="URL path")
    query_string: str = Field(default="", description="Raw query string")
    query_params: dict[str, Any] = Field(default_factory=dict, description="Parsed query parameters")
    
    # Headers
    headers: dict[str, str] = Field(default_factory=dict, description="Request headers")
    user_agent: str = Field(default="", description="User-Agent header")
    content_type: str = Field(default="", description="Content-Type header")
    origin: Optional[str] = Field(default=None, description="Origin header")
    referer: Optional[str] = Field(default=None, description="Referer header")
    
    # Body
    body_raw: bytes = Field(default=b"", description="Raw request body")
    body_text: str = Field(default="", description="Decoded body text")
    body_json: Optional[dict[str, Any]] = Field(default=None, description="Parsed JSON body")
    
    # Normalised payloads (decoded for analysis)
    payload_normalised: str = Field(default="", description="Combined normalised payload")
    path_normalised: str = Field(default="", description="Normalised URL path")
    query_normalised: str = Field(default="", description="Normalised query string")
    body_normalised: str = Field(default="", description="Normalised body content")
    
    # Metadata
    tls_version: Optional[str] = Field(default=None, description="TLS version")
    http_version: str = Field(default="1.1", description="HTTP version")


class DetectionResult(BaseModel):
    """Result of WAF detection analysis."""
    
    model_config = ConfigDict(str_strip_whitespace=True)
    
    # Detection outcome
    is_attack: bool = Field(default=False, description="Whether an attack was detected")
    action: WAFAction = Field(default=WAFAction.ALLOW, description="WAF action to take")
    
    # Attack details
    attack_types: list[AttackType] = Field(default_factory=list, description="Detected attack types")
    owasp_categories: list[OWASPCategory] = Field(default_factory=list, description="OWASP categories")
    severity: Severity = Field(default=Severity.LOW, description="Attack severity")
    
    # Rule matches
    matched_rules: list[str] = Field(default_factory=list, description="IDs of matched rules")
    matched_patterns: list[str] = Field(default_factory=list, description="Patterns that matched")
    
    # ML scores
    ml_anomaly_score: Optional[float] = Field(default=None, description="Isolation Forest score")
    ml_attack_probability: Optional[float] = Field(default=None, description="LR attack probability")
    ml_flagged: bool = Field(default=False, description="Whether ML flagged as anomaly")
    
    # Behavioral flags
    behavioral_flags: list[str] = Field(default_factory=list, description="Behavioral analysis flags")
    
    # Processing metadata
    processing_time_ms: float = Field(default=0.0, description="WAF processing time")
    detection_source: str = Field(default="", description="What triggered detection")


# =============================================================================
# Response Schemas
# =============================================================================

class WAFBlockResponse(BaseModel):
    """Response returned when a request is blocked."""
    
    model_config = ConfigDict(str_strip_whitespace=True)
    
    error: str = Field(default="Access Denied", description="Error message")
    code: str = Field(default="WAF_BLOCKED", description="Error code")
    request_id: str = Field(..., description="Request ID for reference")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    reason: str = Field(default="", description="Block reason")
    severity: Severity = Field(default=Severity.MEDIUM, description="Threat severity")
    owasp_category: Optional[str] = Field(default=None, description="OWASP category")
    support_id: Optional[str] = Field(default=None, description="Support reference ID")


class WAFChallengeResponse(BaseModel):
    """Response returned when a CAPTCHA challenge is required."""
    
    challenge_required: bool = Field(default=True)
    challenge_type: str = Field(default="captcha")
    challenge_url: str = Field(..., description="URL to complete challenge")
    request_id: str = Field(..., description="Request ID")
    expires_at: datetime = Field(..., description="Challenge expiration time")


class HealthResponse(BaseModel):
    """Health check response."""
    
    status: str = Field(default="healthy")
    version: str = Field(default="1.0.0")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    uptime_seconds: float = Field(default=0.0)
    components: dict[str, str] = Field(default_factory=dict)


# =============================================================================
# Log Schemas
# =============================================================================

class AttackLogEntry(BaseModel):
    """Attack log entry for forensics database."""
    
    model_config = ConfigDict(str_strip_whitespace=True)
    
    id: Optional[UUID] = Field(default=None, description="Log entry UUID")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    request_id: str = Field(..., description="Request ID")
    
    # Source info
    ip_address: str = Field(..., description="Client IP")
    country: Optional[str] = Field(default=None, description="Country code")
    city: Optional[str] = Field(default=None, description="City name")
    latitude: Optional[float] = Field(default=None, description="Latitude")
    longitude: Optional[float] = Field(default=None, description="Longitude")
    asn: Optional[str] = Field(default=None, description="ASN")
    isp: Optional[str] = Field(default=None, description="ISP name")
    is_tor: bool = Field(default=False, description="Is Tor exit node")
    is_proxy: bool = Field(default=False, description="Is proxy/VPN")
    is_datacenter: bool = Field(default=False, description="Is datacenter IP")
    
    # Attack info
    attack_type: str = Field(..., description="Attack type")
    owasp_category: Optional[str] = Field(default=None, description="OWASP category")
    severity: Severity = Field(default=Severity.MEDIUM)
    
    # Request data
    raw_payload: str = Field(default="", description="Raw payload (max 10KB)", max_length=10240)
    user_agent: str = Field(default="", description="User-Agent")
    endpoint: str = Field(..., description="Target endpoint")
    http_method: str = Field(..., description="HTTP method")
    
    # WAF decision
    blocked: bool = Field(default=False, description="Was request blocked")
    action_taken: WAFAction = Field(default=WAFAction.ALLOW)
    
    # ML info
    ml_score: Optional[float] = Field(default=None, description="ML anomaly score")
    rule_matched: Optional[str] = Field(default=None, description="Matched rule ID")
    
    # Response
    response_code: int = Field(default=200, description="HTTP response code")
    
    # Session
    session_id: Optional[str] = Field(default=None, description="Session ID if available")
    
    # Integrity
    log_hash: Optional[str] = Field(default=None, description="SHA-256 chain hash")
    previous_hash: Optional[str] = Field(default=None, description="Previous entry hash")


# =============================================================================
# Rule Schemas
# =============================================================================

class WAFRule(BaseModel):
    """WAF detection rule definition."""
    
    model_config = ConfigDict(str_strip_whitespace=True)
    
    id: str = Field(..., description="Unique rule ID")
    name: str = Field(..., description="Rule name")
    description: str = Field(default="", description="Rule description")
    
    # Rule pattern
    pattern: str = Field(..., description="Regex pattern to match")
    pattern_type: str = Field(default="regex", description="Pattern type: regex or string")
    
    # Where to apply
    targets: list[str] = Field(
        default_factory=lambda: ["path", "query", "body", "headers"],
        description="Request parts to check"
    )
    
    # Classification
    attack_type: AttackType = Field(..., description="Attack type this rule detects")
    owasp_category: OWASPCategory = Field(..., description="OWASP category")
    severity: Severity = Field(default=Severity.MEDIUM)
    
    # Behavior
    enabled: bool = Field(default=True, description="Is rule active")
    mode: WAFMode = Field(default=WAFMode.BLOCK, description="Rule mode")
    
    # Metadata
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    tags: list[str] = Field(default_factory=list)


class VirtualPatch(BaseModel):
    """Virtual patch rule for zero-day protection."""
    
    model_config = ConfigDict(str_strip_whitespace=True)
    
    id: str = Field(..., description="Patch ID")
    name: str = Field(..., description="Patch name")
    cve_id: Optional[str] = Field(default=None, description="CVE reference")
    description: str = Field(default="", description="Patch description")
    
    # Match criteria
    endpoint_pattern: str = Field(..., description="Endpoint regex pattern")
    param_pattern: Optional[str] = Field(default=None, description="Parameter pattern")
    payload_pattern: Optional[str] = Field(default=None, description="Payload pattern")
    
    # Action
    action: WAFAction = Field(default=WAFAction.BLOCK)
    severity: Severity = Field(default=Severity.HIGH)
    
    # Lifecycle
    enabled: bool = Field(default=True)
    applied_at: datetime = Field(default_factory=datetime.utcnow)
    expires_at: Optional[datetime] = Field(default=None, description="Patch expiration")


# =============================================================================
# GeoIP Schemas
# =============================================================================

class GeoIPInfo(BaseModel):
    """GeoIP lookup result."""
    
    model_config = ConfigDict(str_strip_whitespace=True)
    
    ip: str = Field(..., description="IP address")
    country_code: Optional[str] = Field(default=None, description="ISO country code")
    country_name: Optional[str] = Field(default=None, description="Country name")
    region: Optional[str] = Field(default=None, description="Region/state")
    city: Optional[str] = Field(default=None, description="City name")
    latitude: Optional[float] = Field(default=None)
    longitude: Optional[float] = Field(default=None)
    timezone: Optional[str] = Field(default=None)
    asn: Optional[str] = Field(default=None, description="AS number")
    isp: Optional[str] = Field(default=None, description="ISP name")
    org: Optional[str] = Field(default=None, description="Organization")
    is_proxy: bool = Field(default=False)
    is_vpn: bool = Field(default=False)
    is_tor: bool = Field(default=False)
    is_datacenter: bool = Field(default=False)
    is_mobile: bool = Field(default=False)
    threat_score: Optional[int] = Field(default=None, description="AbuseIPDB score")


# =============================================================================
# Feature Vector Schema (for ML)
# =============================================================================

class MLFeatureVector(BaseModel):
    """Feature vector for ML model inference."""
    
    total_payload_length: int = Field(default=0)
    url_length: int = Field(default=0)
    body_length: int = Field(default=0)
    special_char_count: int = Field(default=0)
    shannon_entropy: float = Field(default=0.0)
    http_verb_encoded: int = Field(default=0)
    url_path_depth: int = Field(default=0)
    num_query_params: int = Field(default=0)
    num_unique_chars: int = Field(default=0)
    digit_ratio: float = Field(default=0.0)
    uppercase_ratio: float = Field(default=0.0)
    body_url_length_ratio: float = Field(default=0.0)
    content_type_encoded: int = Field(default=0)
    request_hour: int = Field(default=0)
    non_printable_ratio: float = Field(default=0.0)
    
    def to_array(self) -> list[float]:
        """Convert to array for model input."""
        return [
            float(self.total_payload_length),
            float(self.url_length),
            float(self.body_length),
            float(self.special_char_count),
            self.shannon_entropy,
            float(self.http_verb_encoded),
            float(self.url_path_depth),
            float(self.num_query_params),
            float(self.num_unique_chars),
            self.digit_ratio,
            self.uppercase_ratio,
            self.body_url_length_ratio,
            float(self.content_type_encoded),
            float(self.request_hour),
            self.non_printable_ratio,
        ]
