"""
SentinelAI Database Models

SQLAlchemy ORM models for all database tables.
Includes forensics logs, rules, blocks, alerts, and more.

Module 10: Database Models
"""

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Base class for all models."""
    pass


# =============================================================================
# Forensics Logging (Module 9)
# =============================================================================

class AttackLog(Base):
    """
    Main attack log table for forensics.
    
    Stores all detected attacks with full request details,
    GeoIP info, ML scores, and SHA-256 chain for integrity.
    """
    
    __tablename__ = "attack_logs"
    
    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=func.now(),
        index=True,
    )
    request_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    
    # Source information
    ip_address: Mapped[str] = mapped_column(String(45), index=True)  # IPv6 max length
    country: Mapped[Optional[str]] = mapped_column(String(2))
    city: Mapped[Optional[str]] = mapped_column(String(100))
    latitude: Mapped[Optional[float]] = mapped_column(Float)
    longitude: Mapped[Optional[float]] = mapped_column(Float)
    asn: Mapped[Optional[str]] = mapped_column(String(20))
    isp: Mapped[Optional[str]] = mapped_column(String(200))
    is_tor: Mapped[bool] = mapped_column(Boolean, default=False)
    is_proxy: Mapped[bool] = mapped_column(Boolean, default=False)
    is_datacenter: Mapped[bool] = mapped_column(Boolean, default=False)
    
    # Attack details
    attack_type: Mapped[str] = mapped_column(String(50), index=True)
    owasp_category: Mapped[Optional[str]] = mapped_column(String(100), index=True)
    severity: Mapped[str] = mapped_column(String(20), index=True)
    
    # Request data
    raw_payload: Mapped[Optional[str]] = mapped_column(Text)  # Max 10KB
    user_agent: Mapped[Optional[str]] = mapped_column(String(500))
    endpoint: Mapped[str] = mapped_column(String(2000), index=True)
    http_method: Mapped[str] = mapped_column(String(10))
    headers: Mapped[Optional[dict]] = mapped_column(JSONB)
    query_params: Mapped[Optional[dict]] = mapped_column(JSONB)
    
    # WAF decision
    blocked: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    action_taken: Mapped[str] = mapped_column(String(20))
    
    # ML info
    ml_score: Mapped[Optional[float]] = mapped_column(Float)
    ml_attack_probability: Mapped[Optional[float]] = mapped_column(Float)
    rule_matched: Mapped[Optional[str]] = mapped_column(String(50))
    
    # Response
    response_code: Mapped[int] = mapped_column(Integer, default=200)
    
    # Session
    session_id: Mapped[Optional[str]] = mapped_column(String(100))
    
    # Integrity chain (PCI DSS)
    log_hash: Mapped[Optional[str]] = mapped_column(String(64))
    previous_hash: Mapped[Optional[str]] = mapped_column(String(64))
    
    # GDPR
    anonymized: Mapped[bool] = mapped_column(Boolean, default=False)
    
    __table_args__ = (
        Index("ix_attack_logs_ip_timestamp", "ip_address", "timestamp"),
        Index("ix_attack_logs_attack_timestamp", "attack_type", "timestamp"),
    )


# =============================================================================
# WAF Rules (Module 2)
# =============================================================================

class WAFRule(Base):
    """WAF detection rule definition."""
    
    __tablename__ = "waf_rules"
    
    id: Mapped[str] = mapped_column(String(50), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[Optional[str]] = mapped_column(Text)
    
    # Rule pattern
    pattern: Mapped[str] = mapped_column(Text)
    pattern_type: Mapped[str] = mapped_column(String(20), default="regex")
    
    # Where to apply
    targets: Mapped[list] = mapped_column(JSONB, default=["path", "query", "body"])
    
    # Classification
    attack_type: Mapped[str] = mapped_column(String(50))
    owasp_category: Mapped[str] = mapped_column(String(100))
    severity: Mapped[str] = mapped_column(String(20))
    
    # Behavior
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    mode: Mapped[str] = mapped_column(String(20), default="BLOCK")
    
    # Metadata
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), onupdate=func.now())
    created_by: Mapped[Optional[str]] = mapped_column(String(100))
    tags: Mapped[Optional[list]] = mapped_column(JSONB)


# =============================================================================
# Virtual Patches (Module 7)
# =============================================================================

class VirtualPatch(Base):
    """Virtual patch rule for zero-day protection."""
    
    __tablename__ = "virtual_patches"
    
    id: Mapped[str] = mapped_column(String(50), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    cve_id: Mapped[Optional[str]] = mapped_column(String(20), index=True)
    description: Mapped[Optional[str]] = mapped_column(Text)
    
    # Match criteria
    endpoint_pattern: Mapped[str] = mapped_column(Text)
    param_pattern: Mapped[Optional[str]] = mapped_column(Text)
    payload_pattern: Mapped[Optional[str]] = mapped_column(Text)
    http_methods: Mapped[Optional[list]] = mapped_column(JSONB)
    
    # Action
    action: Mapped[str] = mapped_column(String(20), default="BLOCK")
    severity: Mapped[str] = mapped_column(String(20), default="HIGH")
    
    # Lifecycle
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    applied_by: Mapped[Optional[str]] = mapped_column(String(100))


# =============================================================================
# IP Management (Module 4)
# =============================================================================

class BlockedIP(Base):
    """Blocked IP addresses (persistent storage)."""
    
    __tablename__ = "blocked_ips"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, index=True)
    block_type: Mapped[str] = mapped_column(String(20))  # TEMPORARY, MEDIUM, LONG, PERMANENT
    reason: Mapped[str] = mapped_column(Text)
    attack_type: Mapped[Optional[str]] = mapped_column(String(50))
    
    # GeoIP info
    country: Mapped[Optional[str]] = mapped_column(String(2))
    asn: Mapped[Optional[str]] = mapped_column(String(20))
    
    # Metadata
    blocked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    blocked_by: Mapped[str] = mapped_column(String(100), default="auto")
    strike_count: Mapped[int] = mapped_column(Integer, default=1)


class WhitelistIP(Base):
    """Whitelisted IP addresses."""
    
    __tablename__ = "whitelist_ips"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, index=True)
    reason: Mapped[Optional[str]] = mapped_column(Text)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    added_by: Mapped[str] = mapped_column(String(100))


class CountryBlock(Base):
    """Blocked countries."""
    
    __tablename__ = "country_blocks"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    country_code: Mapped[str] = mapped_column(String(2), unique=True, index=True)
    country_name: Mapped[Optional[str]] = mapped_column(String(100))
    blocked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    blocked_by: Mapped[str] = mapped_column(String(100))


class ASNBlock(Base):
    """Blocked ASNs."""
    
    __tablename__ = "asn_blocks"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asn: Mapped[str] = mapped_column(String(20), unique=True, index=True)
    name: Mapped[Optional[str]] = mapped_column(String(200))
    blocked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    blocked_by: Mapped[str] = mapped_column(String(100))


# =============================================================================
# Behavioral Events (Module 5)
# =============================================================================

class BehavioralEvent(Base):
    """Behavioral analysis events."""
    
    __tablename__ = "behavioral_events"
    
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), index=True)
    
    ip_address: Mapped[str] = mapped_column(String(45), index=True)
    event_type: Mapped[str] = mapped_column(String(50), index=True)  # bot, brute_force, scraping, etc.
    severity: Mapped[str] = mapped_column(String(20))
    
    details: Mapped[Optional[dict]] = mapped_column(JSONB)
    action_taken: Mapped[Optional[str]] = mapped_column(String(20))


# =============================================================================
# API Security (Module 6)
# =============================================================================

class APIRateLimit(Base):
    """API rate limiting configuration."""
    
    __tablename__ = "api_rate_limits"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_pattern: Mapped[str] = mapped_column(String(500), unique=True)
    requests_per_minute: Mapped[int] = mapped_column(Integer, default=60)
    requests_per_hour: Mapped[Optional[int]] = mapped_column(Integer)
    burst_limit: Mapped[Optional[int]] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


class JWTViolation(Base):
    """JWT attack attempts."""
    
    __tablename__ = "jwt_violations"
    
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), index=True)
    
    ip_address: Mapped[str] = mapped_column(String(45), index=True)
    violation_type: Mapped[str] = mapped_column(String(50))  # alg_none, expired, tampered, etc.
    jwt_header: Mapped[Optional[str]] = mapped_column(Text)
    endpoint: Mapped[str] = mapped_column(String(2000))
    blocked: Mapped[bool] = mapped_column(Boolean, default=True)


# =============================================================================
# File Scanning (Module 8)
# =============================================================================

class FileScanResult(Base):
    """File upload scan results."""
    
    __tablename__ = "file_scan_results"
    
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), index=True)
    
    file_hash: Mapped[str] = mapped_column(String(64), index=True)  # SHA-256
    filename: Mapped[str] = mapped_column(String(500))
    mime_type: Mapped[str] = mapped_column(String(100))
    file_size: Mapped[int] = mapped_column(Integer)
    
    scan_result: Mapped[str] = mapped_column(String(20))  # clean, malicious, suspicious
    threats_found: Mapped[Optional[list]] = mapped_column(JSONB)
    
    ip_address: Mapped[str] = mapped_column(String(45))
    endpoint: Mapped[str] = mapped_column(String(2000))
    blocked: Mapped[bool] = mapped_column(Boolean, default=False)


# =============================================================================
# Alerts (Module 12)
# =============================================================================

class Alert(Base):
    """Alert history."""
    
    __tablename__ = "alerts"
    
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), index=True)
    
    alert_type: Mapped[str] = mapped_column(String(50))  # telegram, email, slack
    severity: Mapped[str] = mapped_column(String(20))
    title: Mapped[str] = mapped_column(String(200))
    message: Mapped[str] = mapped_column(Text)
    
    # Related event
    attack_log_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), ForeignKey("attack_logs.id"))
    ip_address: Mapped[Optional[str]] = mapped_column(String(45))
    
    # Delivery status
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending, sent, failed, suppressed
    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    error_message: Mapped[Optional[str]] = mapped_column(Text)
    
    # Rate limiting
    suppressed: Mapped[bool] = mapped_column(Boolean, default=False)
    suppression_reason: Mapped[Optional[str]] = mapped_column(String(200))


# =============================================================================
# Honeypots (Module 14)
# =============================================================================

class HoneypotHit(Base):
    """Honeypot trap access logs."""
    
    __tablename__ = "honeypot_hits"
    
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), index=True)
    
    ip_address: Mapped[str] = mapped_column(String(45), index=True)
    endpoint: Mapped[str] = mapped_column(String(2000))
    honeypot_type: Mapped[str] = mapped_column(String(50))  # admin, config, git, etc.
    
    # Full request data
    http_method: Mapped[str] = mapped_column(String(10))
    headers: Mapped[Optional[dict]] = mapped_column(JSONB)
    body: Mapped[Optional[str]] = mapped_column(Text)
    user_agent: Mapped[Optional[str]] = mapped_column(String(500))
    
    # GeoIP
    country: Mapped[Optional[str]] = mapped_column(String(2))
    city: Mapped[Optional[str]] = mapped_column(String(100))
    
    # Action
    blocked: Mapped[bool] = mapped_column(Boolean, default=True)
    alert_sent: Mapped[bool] = mapped_column(Boolean, default=False)


class CanaryToken(Base):
    """Canary tokens for detection."""
    
    __tablename__ = "canary_tokens"
    
    id: Mapped[str] = mapped_column(String(50), primary_key=True)
    token_type: Mapped[str] = mapped_column(String(50))  # api_key, db_credential, aws_key
    token_value: Mapped[str] = mapped_column(String(500), unique=True)
    description: Mapped[Optional[str]] = mapped_column(Text)
    
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    triggered_count: Mapped[int] = mapped_column(Integer, default=0)
    last_triggered: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


# =============================================================================
# Reports (Module 15)
# =============================================================================

class ReportHistory(Base):
    """Generated report history."""
    
    __tablename__ = "report_history"
    
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    
    report_type: Mapped[str] = mapped_column(String(50))  # daily, weekly, monthly, custom
    date_range_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    date_range_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    
    filename: Mapped[str] = mapped_column(String(200))
    file_path: Mapped[str] = mapped_column(String(500))
    file_size: Mapped[int] = mapped_column(Integer)
    
    generated_by: Mapped[str] = mapped_column(String(100))
    
    # Report metadata
    total_attacks: Mapped[int] = mapped_column(Integer, default=0)
    total_blocked: Mapped[int] = mapped_column(Integer, default=0)
    top_attack_type: Mapped[Optional[str]] = mapped_column(String(50))


# =============================================================================
# Threat Intelligence (Module 16)
# =============================================================================

class ThreatIntelCache(Base):
    """Cached threat intelligence data."""
    
    __tablename__ = "threat_intel_cache"
    
    ip_address: Mapped[str] = mapped_column(String(45), primary_key=True)
    
    # AbuseIPDB data
    abuseipdb_score: Mapped[Optional[int]] = mapped_column(Integer)
    abuseipdb_reports: Mapped[Optional[int]] = mapped_column(Integer)
    abuseipdb_last_reported: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    
    # Classification
    is_tor_exit: Mapped[bool] = mapped_column(Boolean, default=False)
    is_known_attacker: Mapped[bool] = mapped_column(Boolean, default=False)
    is_bot: Mapped[bool] = mapped_column(Boolean, default=False)
    
    categories: Mapped[Optional[list]] = mapped_column(JSONB)
    
    # Cache metadata
    cached_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


# =============================================================================
# ML Model Tracking (Module 3)
# =============================================================================

class MLModelVersion(Base):
    """ML model version tracking."""
    
    __tablename__ = "ml_model_versions"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    version: Mapped[str] = mapped_column(String(20), unique=True)
    
    trained_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    training_samples: Mapped[int] = mapped_column(Integer)
    
    # Metrics
    precision: Mapped[float] = mapped_column(Float)
    recall: Mapped[float] = mapped_column(Float)
    f1_score: Mapped[float] = mapped_column(Float)
    accuracy: Mapped[Optional[float]] = mapped_column(Float)
    
    # Model files
    model_path: Mapped[str] = mapped_column(String(500))
    scaler_path: Mapped[str] = mapped_column(String(500))
    lr_model_path: Mapped[Optional[str]] = mapped_column(String(500))
    
    # Status
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    notes: Mapped[Optional[str]] = mapped_column(Text)


# =============================================================================
# Users & RBAC (Module 10)
# =============================================================================

class User(Base):
    """Dashboard users."""
    
    __tablename__ = "users"
    
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    username: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(200))
    
    # Profile
    full_name: Mapped[Optional[str]] = mapped_column(String(200))
    
    # RBAC
    role: Mapped[str] = mapped_column(String(20), default="viewer")  # admin, analyst, viewer
    
    # Status
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now())
    last_login: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    
    # MFA
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_secret: Mapped[Optional[str]] = mapped_column(String(100))


# =============================================================================
# Settings
# =============================================================================

class Setting(Base):
    """Application settings."""
    
    __tablename__ = "settings"
    
    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
    value_type: Mapped[str] = mapped_column(String(20), default="string")  # string, int, float, bool, json
    description: Mapped[Optional[str]] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), onupdate=func.now())
    updated_by: Mapped[Optional[str]] = mapped_column(String(100))


# =============================================================================
# Security Headers Config
# =============================================================================

class SecurityHeaderConfig(Base):
    """Security header configuration per path."""
    
    __tablename__ = "security_headers_config"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    path_pattern: Mapped[str] = mapped_column(String(500), unique=True)
    
    # Headers
    x_frame_options: Mapped[str] = mapped_column(String(50), default="DENY")
    content_security_policy: Mapped[Optional[str]] = mapped_column(Text)
    strict_transport_security: Mapped[Optional[str]] = mapped_column(String(200))
    custom_headers: Mapped[Optional[dict]] = mapped_column(JSONB)
    
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


# =============================================================================
# OWASP Compliance
# =============================================================================

class OWASPComplianceLog(Base):
    """OWASP compliance tracking."""
    
    __tablename__ = "owasp_compliance_log"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    date: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=func.now(), index=True)
    
    category: Mapped[str] = mapped_column(String(100), index=True)  # A01, A02, etc.
    status: Mapped[str] = mapped_column(String(20))  # COVERED, PARTIAL, NOT_COVERED
    
    rules_active: Mapped[int] = mapped_column(Integer, default=0)
    detections_count: Mapped[int] = mapped_column(Integer, default=0)
    
    notes: Mapped[Optional[str]] = mapped_column(Text)
