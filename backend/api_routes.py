"""
SentinelAI - API Routes

Complete REST API endpoints for the SIEM dashboard and WAF management.
This module provides all the API endpoints that the frontend dashboard expects.

Author: SentinelAI Team
Version: 1.0.0
"""

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select, and_, or_
from sqlalchemy.ext.asyncio import AsyncSession

# These will be imported when database is properly initialized
# from database import get_session
# from models import AttackLog, WAFRule, VirtualPatch, BlockedIP, Alert, User

router = APIRouter(prefix="/api", tags=["API"])


# =============================================================================
# Pydantic Models for API
# =============================================================================

class LogFilter(BaseModel):
    """Filter parameters for log queries."""
    severity: Optional[str] = None
    attack_type: Optional[str] = None
    owasp_category: Optional[str] = None
    ip_address: Optional[str] = None
    blocked: Optional[bool] = None
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
    endpoint: Optional[str] = None


class LogResponse(BaseModel):
    """Response model for attack logs."""
    id: str
    timestamp: datetime
    ip_address: str
    country: Optional[str] = None
    city: Optional[str] = None
    attack_type: str
    owasp_category: Optional[str] = None
    severity: str
    endpoint: str
    http_method: str
    blocked: bool
    ml_score: Optional[float] = None
    rule_matched: Optional[str] = None
    user_agent: Optional[str] = None
    payload_preview: Optional[str] = None


class RuleCreate(BaseModel):
    """Model for creating a new WAF rule."""
    name: str = Field(..., min_length=3, max_length=255)
    pattern: str = Field(..., min_length=1)
    attack_type: str
    owasp_category: Optional[str] = None
    severity: str = "MEDIUM"
    target: str = "all"  # all, path, query, body, headers
    enabled: bool = True
    mode: str = "BLOCK"  # BLOCK, MONITOR
    description: Optional[str] = None


class RuleUpdate(BaseModel):
    """Model for updating an existing WAF rule."""
    name: Optional[str] = None
    pattern: Optional[str] = None
    attack_type: Optional[str] = None
    owasp_category: Optional[str] = None
    severity: Optional[str] = None
    target: Optional[str] = None
    enabled: Optional[bool] = None
    mode: Optional[str] = None
    description: Optional[str] = None


class VirtualPatchCreate(BaseModel):
    """Model for creating a virtual patch."""
    name: str
    cve_id: Optional[str] = None
    endpoint_pattern: str
    param_pattern: Optional[str] = None
    description: Optional[str] = None
    severity: str = "HIGH"
    expires_at: Optional[datetime] = None


class IPBlockRequest(BaseModel):
    """Request to manually block an IP."""
    ip: str
    reason: str
    duration: int = 3600  # seconds, -1 for permanent


class AlertConfigUpdate(BaseModel):
    """Update alert configuration."""
    telegram_enabled: Optional[bool] = None
    email_enabled: Optional[bool] = None
    slack_enabled: Optional[bool] = None
    min_severity: Optional[str] = None
    rate_limit: Optional[int] = None


class ReportGenerateRequest(BaseModel):
    """Request to generate a PDF report."""
    start_date: datetime
    end_date: datetime
    include_ai_summary: bool = True
    report_type: str = "security"  # security, compliance, executive


class AIExplainRequest(BaseModel):
    """Request for AI explanation of an attack."""
    log_id: str


class AIExplainResponse(BaseModel):
    """Response with AI explanation."""
    log_id: str
    attack_type: str
    explanation: str
    owasp_category: str
    risk_level: str
    remediation: str
    confidence: str


class DashboardStats(BaseModel):
    """Dashboard statistics response."""
    total_requests_today: int
    total_blocked_today: int
    active_blocks: int
    requests_per_minute: float
    top_attack_type: Optional[str] = None
    top_attacking_ip: Optional[str] = None
    false_positive_rate: float
    ml_model_version: str
    waf_mode: str


class ThreatIntelLookup(BaseModel):
    """Threat intelligence lookup request."""
    ip: str


class ThreatIntelResponse(BaseModel):
    """Threat intelligence lookup response."""
    ip: str
    abuse_confidence: Optional[int] = None
    country: Optional[str] = None
    isp: Optional[str] = None
    is_tor: bool = False
    is_vpn: bool = False
    is_proxy: bool = False
    is_datacenter: bool = False
    reports: int = 0
    last_reported: Optional[datetime] = None
    categories: list[str] = []


# =============================================================================
# Dashboard Endpoints
# =============================================================================

@router.get("/dashboard/stats", response_model=DashboardStats)
async def get_dashboard_stats():
    """
    Get dashboard statistics for the main overview.
    
    Returns aggregated metrics for the dashboard cards.
    """
    # TODO: Replace with actual database queries
    return DashboardStats(
        total_requests_today=15420,
        total_blocked_today=342,
        active_blocks=23,
        requests_per_minute=25.7,
        top_attack_type="SQL_INJECTION",
        top_attacking_ip="45.33.32.156",
        false_positive_rate=0.02,
        ml_model_version="1.0.0",
        waf_mode="BLOCK"
    )


@router.get("/dashboard/charts/attacks-by-type")
async def get_attacks_by_type(hours: int = 24):
    """Get attack distribution by type for donut chart."""
    # TODO: Replace with actual database query
    return {
        "data": [
            {"name": "SQL Injection", "value": 145, "color": "#ef4444"},
            {"name": "XSS", "value": 89, "color": "#f97316"},
            {"name": "Path Traversal", "value": 56, "color": "#eab308"},
            {"name": "Command Injection", "value": 34, "color": "#22c55e"},
            {"name": "SSRF", "value": 18, "color": "#3b82f6"},
        ]
    }


@router.get("/dashboard/charts/attacks-per-hour")
async def get_attacks_per_hour(hours: int = 24):
    """Get attacks per hour for bar chart."""
    # TODO: Replace with actual database query
    now = datetime.now(timezone.utc)
    data = []
    for i in range(hours):
        hour = now - timedelta(hours=hours - i - 1)
        data.append({
            "hour": hour.strftime("%H:00"),
            "attacks": 10 + (i * 3) % 50,
            "blocked": 8 + (i * 2) % 40,
        })
    return {"data": data}


@router.get("/dashboard/charts/traffic")
async def get_traffic_data(minutes: int = 60):
    """Get traffic data for line chart."""
    # TODO: Replace with actual database query
    now = datetime.now(timezone.utc)
    data = []
    for i in range(minutes):
        minute = now - timedelta(minutes=minutes - i - 1)
        data.append({
            "time": minute.strftime("%H:%M"),
            "requests": 20 + (i * 7) % 100,
            "blocked": 2 + (i * 2) % 15,
        })
    return {"data": data}


@router.get("/dashboard/owasp-compliance")
async def get_owasp_compliance():
    """Get OWASP Top 10 compliance status."""
    return {
        "categories": [
            {"id": "A01", "name": "Broken Access Control", "status": "covered", "events": 45},
            {"id": "A02", "name": "Cryptographic Failures", "status": "covered", "events": 12},
            {"id": "A03", "name": "Injection", "status": "covered", "events": 234},
            {"id": "A04", "name": "Insecure Design", "status": "partial", "events": 8},
            {"id": "A05", "name": "Security Misconfiguration", "status": "covered", "events": 67},
            {"id": "A06", "name": "Vulnerable Components", "status": "covered", "events": 23},
            {"id": "A07", "name": "Auth Failures", "status": "covered", "events": 89},
            {"id": "A08", "name": "Software Integrity", "status": "covered", "events": 5},
            {"id": "A09", "name": "Logging Failures", "status": "covered", "events": 0},
            {"id": "A10", "name": "SSRF", "status": "covered", "events": 18},
        ]
    }


@router.get("/dashboard/world-map")
async def get_world_map_data():
    """Get attack origins for world map visualization."""
    # TODO: Replace with actual database query
    return {
        "attacks": [
            {"lat": 55.7558, "lng": 37.6173, "city": "Moscow", "country": "RU", "count": 145, "severity": "high"},
            {"lat": 39.9042, "lng": 116.4074, "city": "Beijing", "country": "CN", "count": 89, "severity": "high"},
            {"lat": 37.5665, "lng": 126.9780, "city": "Seoul", "country": "KR", "count": 56, "severity": "medium"},
            {"lat": 51.5074, "lng": -0.1278, "city": "London", "country": "GB", "count": 34, "severity": "low"},
            {"lat": 40.7128, "lng": -74.0060, "city": "New York", "country": "US", "count": 23, "severity": "low"},
        ]
    }


# =============================================================================
# Logs Endpoints
# =============================================================================

@router.get("/logs")
async def get_logs(
    limit: int = Query(default=100, le=1000),
    offset: int = Query(default=0, ge=0),
    severity: Optional[str] = None,
    attack_type: Optional[str] = None,
    owasp_category: Optional[str] = None,
    ip_address: Optional[str] = None,
    blocked: Optional[bool] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    search: Optional[str] = None,
):
    """
    Get attack logs with filtering and pagination.
    
    Supports filtering by severity, attack type, IP, date range, etc.
    """
    # TODO: Replace with actual database query
    sample_logs = []
    now = datetime.now(timezone.utc)
    
    attack_types = ["SQL_INJECTION", "XSS", "PATH_TRAVERSAL", "COMMAND_INJECTION", "SSRF"]
    severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    
    for i in range(min(limit, 50)):
        sample_logs.append({
            "id": str(uuid4()),
            "timestamp": (now - timedelta(minutes=i * 5)).isoformat(),
            "ip_address": f"192.168.1.{100 + i}",
            "country": "US" if i % 3 == 0 else "CN" if i % 3 == 1 else "RU",
            "city": "New York" if i % 3 == 0 else "Beijing" if i % 3 == 1 else "Moscow",
            "attack_type": attack_types[i % len(attack_types)],
            "owasp_category": f"A0{(i % 10) + 1}",
            "severity": severities[i % len(severities)],
            "endpoint": f"/api/endpoint{i}",
            "http_method": "GET" if i % 2 == 0 else "POST",
            "blocked": i % 5 != 0,
            "ml_score": 0.7 + (i % 30) / 100,
            "rule_matched": f"rule_{i % 10}",
            "user_agent": "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1)",
            "payload_preview": "' OR 1=1--" if i % 2 == 0 else "<script>alert(1)</script>",
        })
    
    return {
        "logs": sample_logs,
        "total": 1250,
        "limit": limit,
        "offset": offset,
    }


@router.get("/logs/{log_id}")
async def get_log_detail(log_id: str):
    """Get detailed information for a specific log entry."""
    # TODO: Replace with actual database query
    return {
        "id": log_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "ip_address": "192.168.1.100",
        "country": "RU",
        "city": "Moscow",
        "lat": 55.7558,
        "lng": 37.6173,
        "asn": "AS12345",
        "isp": "Example ISP",
        "attack_type": "SQL_INJECTION",
        "owasp_category": "A03",
        "severity": "HIGH",
        "endpoint": "/api/login",
        "http_method": "POST",
        "blocked": True,
        "ml_score": 0.95,
        "ml_attack_probability": 0.92,
        "rule_matched": "sql_injection_union",
        "user_agent": "sqlmap/1.0",
        "raw_payload": "username=admin' UNION SELECT 1,2,3--&password=test",
        "headers": {
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "sqlmap/1.0",
        },
        "response_code": 403,
        "log_hash": hashlib.sha256(log_id.encode()).hexdigest(),
    }


@router.get("/logs/export")
async def export_logs(
    format: str = Query(default="json", regex="^(json|csv|cef)$"),
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
):
    """Export logs in JSON, CSV, or CEF format."""
    # TODO: Implement actual export
    if format == "csv":
        content = "id,timestamp,ip_address,attack_type,severity,blocked\n"
        content += f"{uuid4()},{datetime.now().isoformat()},192.168.1.100,SQL_INJECTION,HIGH,true\n"
        return StreamingResponse(
            iter([content]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=logs.csv"}
        )
    elif format == "cef":
        content = "CEF:0|SentinelAI|WAF|1.0|SQL_INJECTION|SQL Injection Detected|8|src=192.168.1.100\n"
        return StreamingResponse(
            iter([content]),
            media_type="text/plain",
            headers={"Content-Disposition": "attachment; filename=logs.cef"}
        )
    else:
        return {"logs": [], "exported_at": datetime.now(timezone.utc).isoformat()}


# =============================================================================
# Rules Endpoints
# =============================================================================

@router.get("/rules")
async def get_rules(
    enabled: Optional[bool] = None,
    attack_type: Optional[str] = None,
    owasp_category: Optional[str] = None,
):
    """Get all WAF rules with optional filtering."""
    # TODO: Replace with actual database query
    rules = [
        {
            "id": "rule_1",
            "name": "SQL Injection - Union Select",
            "pattern": r"(?i)union\s+(all\s+)?select",
            "attack_type": "SQL_INJECTION",
            "owasp_category": "A03",
            "severity": "HIGH",
            "target": "all",
            "enabled": True,
            "mode": "BLOCK",
            "hits": 145,
            "last_hit": datetime.now(timezone.utc).isoformat(),
        },
        {
            "id": "rule_2",
            "name": "XSS - Script Tag",
            "pattern": r"<script[^>]*>",
            "attack_type": "XSS",
            "owasp_category": "A03",
            "severity": "HIGH",
            "target": "all",
            "enabled": True,
            "mode": "BLOCK",
            "hits": 89,
            "last_hit": datetime.now(timezone.utc).isoformat(),
        },
        {
            "id": "rule_3",
            "name": "Path Traversal",
            "pattern": r"\.\./|\.\.\\",
            "attack_type": "PATH_TRAVERSAL",
            "owasp_category": "A01",
            "severity": "MEDIUM",
            "target": "path",
            "enabled": True,
            "mode": "BLOCK",
            "hits": 56,
            "last_hit": datetime.now(timezone.utc).isoformat(),
        },
    ]
    return {"rules": rules, "total": len(rules)}


@router.post("/rules", status_code=status.HTTP_201_CREATED)
async def create_rule(rule: RuleCreate):
    """Create a new WAF rule."""
    # TODO: Replace with actual database insert
    return {
        "id": str(uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        **rule.model_dump(),
    }


@router.get("/rules/{rule_id}")
async def get_rule(rule_id: str):
    """Get a specific WAF rule by ID."""
    # TODO: Replace with actual database query
    return {
        "id": rule_id,
        "name": "SQL Injection - Union Select",
        "pattern": r"(?i)union\s+(all\s+)?select",
        "attack_type": "SQL_INJECTION",
        "owasp_category": "A03",
        "severity": "HIGH",
        "target": "all",
        "enabled": True,
        "mode": "BLOCK",
        "description": "Detects SQL injection using UNION SELECT statements",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "hits": 145,
    }


@router.put("/rules/{rule_id}")
async def update_rule(rule_id: str, rule: RuleUpdate):
    """Update an existing WAF rule."""
    # TODO: Replace with actual database update
    return {
        "id": rule_id,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        **{k: v for k, v in rule.model_dump().items() if v is not None},
    }


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(rule_id: str):
    """Delete a WAF rule."""
    # TODO: Replace with actual database delete
    return None


@router.post("/rules/{rule_id}/toggle")
async def toggle_rule(rule_id: str):
    """Enable or disable a rule."""
    # TODO: Replace with actual database update
    return {"id": rule_id, "enabled": True, "toggled_at": datetime.now(timezone.utc).isoformat()}


# =============================================================================
# Virtual Patches Endpoints
# =============================================================================

@router.get("/virtual-patches")
async def get_virtual_patches():
    """Get all virtual patches."""
    return {
        "patches": [
            {
                "id": "vp_1",
                "name": "CVE-2024-1234 Mitigation",
                "cve_id": "CVE-2024-1234",
                "endpoint_pattern": "/api/upload/*",
                "param_pattern": "file.*\\.php",
                "severity": "CRITICAL",
                "enabled": True,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
                "hits": 12,
            }
        ],
        "total": 1,
    }


@router.post("/virtual-patches", status_code=status.HTTP_201_CREATED)
async def create_virtual_patch(patch: VirtualPatchCreate):
    """Create a new virtual patch for zero-day protection."""
    return {
        "id": str(uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        **patch.model_dump(),
    }


# =============================================================================
# IP Blocking Endpoints
# =============================================================================

@router.get("/blocked-ips")
async def get_blocked_ips():
    """Get all blocked IPs."""
    return {
        "blocked_ips": [
            {
                "ip": "45.33.32.156",
                "reason": "Multiple SQL injection attempts",
                "blocked_at": datetime.now(timezone.utc).isoformat(),
                "expires_at": (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(),
                "strike_count": 15,
                "is_permanent": False,
                "country": "RU",
            },
            {
                "ip": "185.220.101.1",
                "reason": "Tor exit node - automated block",
                "blocked_at": datetime.now(timezone.utc).isoformat(),
                "expires_at": None,
                "strike_count": 0,
                "is_permanent": True,
                "country": "DE",
            },
        ],
        "total": 2,
    }


@router.post("/waf/block")
async def block_ip(request: IPBlockRequest):
    """Manually block an IP address."""
    return {
        "ip": request.ip,
        "reason": request.reason,
        "duration": request.duration,
        "blocked_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (
            (datetime.now(timezone.utc) + timedelta(seconds=request.duration)).isoformat()
            if request.duration > 0
            else None
        ),
    }


@router.delete("/waf/block/{ip}")
async def unblock_ip(ip: str):
    """Unblock an IP address."""
    return {"ip": ip, "unblocked_at": datetime.now(timezone.utc).isoformat()}


@router.get("/whitelist")
async def get_whitelist():
    """Get whitelisted IPs."""
    return {
        "whitelist": [
            {"ip": "10.0.0.0/8", "reason": "Internal network", "added_at": datetime.now(timezone.utc).isoformat()},
            {"ip": "192.168.1.1", "reason": "Admin workstation", "added_at": datetime.now(timezone.utc).isoformat()},
        ]
    }


@router.post("/whitelist")
async def add_to_whitelist(ip: str, reason: str = "Manual whitelist"):
    """Add an IP to the whitelist."""
    return {"ip": ip, "reason": reason, "added_at": datetime.now(timezone.utc).isoformat()}


# =============================================================================
# Alerts Endpoints
# =============================================================================

@router.get("/alerts")
async def get_alerts(
    limit: int = 100,
    status: Optional[str] = None,  # sent, failed, suppressed
):
    """Get alert history."""
    return {
        "alerts": [
            {
                "id": str(uuid4()),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "type": "CRITICAL",
                "channel": "telegram",
                "message": "🚨 SQL Injection | IP: 45.33.32.156 | Endpoint: /api/login",
                "status": "sent",
                "log_id": str(uuid4()),
            },
            {
                "id": str(uuid4()),
                "timestamp": (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat(),
                "type": "HIGH",
                "channel": "email",
                "message": "XSS Attack Detected",
                "status": "sent",
                "log_id": str(uuid4()),
            },
        ],
        "total": 2,
    }


@router.get("/alerts/config")
async def get_alert_config():
    """Get current alert configuration."""
    return {
        "telegram_enabled": True,
        "telegram_configured": True,
        "email_enabled": True,
        "email_configured": True,
        "slack_enabled": False,
        "slack_configured": False,
        "min_severity": "HIGH",
        "rate_limit_per_ip": 4,  # alerts per hour per IP
        "rate_limit_total": 20,  # total alerts per hour
    }


@router.put("/alerts/config")
async def update_alert_config(config: AlertConfigUpdate):
    """Update alert configuration."""
    return {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        **{k: v for k, v in config.model_dump().items() if v is not None},
    }


# =============================================================================
# Reports Endpoints
# =============================================================================

@router.get("/reports")
async def get_reports():
    """Get list of generated reports."""
    return {
        "reports": [
            {
                "id": str(uuid4()),
                "name": "Security Report - March 2024",
                "type": "security",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "start_date": "2024-03-01",
                "end_date": "2024-03-31",
                "file_size": "2.4 MB",
                "download_url": "/api/reports/download/report_1.pdf",
            }
        ],
        "total": 1,
    }


@router.post("/reports/generate")
async def generate_report(request: ReportGenerateRequest):
    """Generate a new PDF security report."""
    report_id = str(uuid4())
    return {
        "id": report_id,
        "status": "generating",
        "estimated_time": 30,  # seconds
        "message": "Report generation started",
    }


@router.get("/reports/status/{report_id}")
async def get_report_status(report_id: str):
    """Check the status of a report generation."""
    return {
        "id": report_id,
        "status": "completed",
        "download_url": f"/api/reports/download/{report_id}.pdf",
    }


# =============================================================================
# AI Explanation Endpoints
# =============================================================================

@router.post("/ai/explain")
async def explain_attack(request: AIExplainRequest):
    """
    Get AI-powered explanation of an attack.
    
    Uses Groq or Anthropic API to analyze the attack and provide:
    - Attack technique identification
    - Risk assessment
    - Remediation recommendations
    """
    # TODO: Implement actual AI explanation
    return {
        "log_id": request.log_id,
        "attack_type": "SQL Injection (UNION-based)",
        "owasp_category": "A03:2021 - Injection",
        "explanation": """
## Attack Analysis

This request contains a **SQL Injection** attack using the UNION-based technique.

### What the Attacker Was Trying to Do:
1. Inject SQL code into the `id` parameter
2. Use UNION SELECT to combine results with a malicious query
3. Extract sensitive data from the database (potentially user credentials, session tokens)

### Payload Breakdown:
```sql
' UNION SELECT username, password FROM users--
```
- `'` - Closes the original string parameter
- `UNION SELECT` - Combines results with a new query
- `username, password FROM users` - Targets user credentials
- `--` - Comments out the rest of the original query

### Risk Level: **HIGH**

This attack, if successful, could lead to:
- Complete database compromise
- Credential theft
- Data exfiltration
- Privilege escalation
        """,
        "risk_level": "HIGH",
        "remediation": """
## Recommended Fixes

1. **Use Parameterized Queries**:
```python
# Instead of:
query = f"SELECT * FROM products WHERE id = '{user_input}'"

# Use:
cursor.execute("SELECT * FROM products WHERE id = %s", (user_input,))
```

2. **Input Validation**:
```python
if not user_input.isdigit():
    raise ValueError("Invalid ID")
```

3. **Use an ORM** (SQLAlchemy, Django ORM)

4. **Implement WAF rules** (already blocking this attack)
        """,
        "confidence": "HIGH",
        "false_positive_likelihood": "LOW",
    }


@router.post("/ai/chat")
async def ai_chat(message: str):
    """
    AI Security Chat Assistant.
    
    Natural language queries over log data.
    """
    # TODO: Implement actual AI chat
    return {
        "response": f"Based on your query '{message}', I found the following insights:\n\n"
                   "- Today there have been 342 blocked attacks\n"
                   "- SQL Injection is the most common attack type (42%)\n"
                   "- Top attacking IP: 45.33.32.156 from Russia\n"
                   "- Recommendation: Review rules for /api/login endpoint",
        "suggested_queries": [
            "Show me all SSRF attempts today",
            "Which endpoint is most attacked?",
            "Summarize the last critical incident",
        ],
    }


# =============================================================================
# Threat Intelligence Endpoints
# =============================================================================

@router.get("/threat-intel/lookup/{ip}")
async def threat_intel_lookup(ip: str):
    """Look up threat intelligence for an IP address."""
    # TODO: Implement actual API calls
    return {
        "ip": ip,
        "abuse_confidence": 87,
        "country": "RU",
        "country_name": "Russia",
        "isp": "Example Hosting",
        "domain": "example.com",
        "is_tor": True,
        "is_vpn": False,
        "is_proxy": True,
        "is_datacenter": True,
        "reports": 156,
        "last_reported": datetime.now(timezone.utc).isoformat(),
        "categories": ["brute-force", "web-attack", "ssh-attack"],
        "whois": {
            "asn": "AS12345",
            "org": "Example Org",
            "network": "45.33.32.0/24",
        },
    }


@router.get("/threat-intel/stats")
async def threat_intel_stats():
    """Get threat intelligence statistics."""
    return {
        "auto_blocked_today": 45,
        "tor_hits_today": 12,
        "vpn_hits_today": 8,
        "high_risk_ips_cached": 1250,
        "last_sync": datetime.now(timezone.utc).isoformat(),
    }


# =============================================================================
# Settings Endpoints
# =============================================================================

@router.get("/settings")
async def get_settings():
    """Get WAF settings."""
    return {
        "waf_mode": "BLOCK",
        "ml_enabled": True,
        "ml_threshold": 0.7,
        "rate_limit_enabled": True,
        "rate_limit_requests": 100,
        "rate_limit_window": 60,
        "geoip_blocking_enabled": True,
        "blocked_countries": ["KP", "IR"],
        "honeypot_enabled": True,
        "security_headers_enabled": True,
        "log_retention_days": 90,
    }


@router.put("/settings")
async def update_settings(settings: dict):
    """Update WAF settings."""
    return {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        **settings,
    }


@router.get("/settings/users")
async def get_users():
    """Get all users (admin only)."""
    return {
        "users": [
            {
                "id": "user_1",
                "username": "admin",
                "email": "admin@example.com",
                "role": "admin",
                "last_login": datetime.now(timezone.utc).isoformat(),
            },
            {
                "id": "user_2",
                "username": "analyst",
                "email": "analyst@example.com",
                "role": "analyst",
                "last_login": datetime.now(timezone.utc).isoformat(),
            },
        ]
    }


# =============================================================================
# Honeypot Endpoints
# =============================================================================

@router.get("/honeypot/hits")
async def get_honeypot_hits():
    """Get honeypot access attempts."""
    return {
        "hits": [
            {
                "id": str(uuid4()),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "endpoint": "/.env",
                "ip_address": "45.33.32.156",
                "country": "RU",
                "user_agent": "Mozilla/5.0",
                "blocked": True,
                "alerted": True,
            },
            {
                "id": str(uuid4()),
                "timestamp": (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(),
                "endpoint": "/wp-admin",
                "ip_address": "185.220.101.1",
                "country": "DE",
                "user_agent": "python-requests/2.28.0",
                "blocked": True,
                "alerted": True,
            },
        ],
        "total": 2,
    }


@router.get("/honeypot/config")
async def get_honeypot_config():
    """Get honeypot configuration."""
    return {
        "enabled": True,
        "endpoints": [
            "/.env",
            "/.git/config",
            "/wp-admin",
            "/wp-login.php",
            "/phpmyadmin",
            "/admin",
            "/backup.zip",
            "/config.php",
            "/.aws/credentials",
        ],
        "auto_block": True,
        "alert_on_hit": True,
    }
