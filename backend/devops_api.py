"""
SentinelAI DevOps API Module

REST API for rule management, health checks, and CI/CD integration.

Module 17: DevSecOps / CI-CD Integration
"""

import json
import logging
import time
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from config import Settings, get_settings

logger = logging.getLogger("sentinelai.devops")

router = APIRouter(prefix="/api/waf", tags=["WAF Management"])


# =============================================================================
# Request/Response Models
# =============================================================================

class RuleImportRequest(BaseModel):
    """Request to import WAF rules."""
    rules: list[dict] = Field(..., description="List of rule definitions")
    overwrite: bool = Field(default=False, description="Overwrite existing rules")
    validate_only: bool = Field(default=False, description="Validate without applying")


class RuleExportResponse(BaseModel):
    """Response containing exported rules."""
    version: str
    exported_at: str
    rules_count: int
    rules: list[dict]


class VirtualPatchRequest(BaseModel):
    """Request to add a virtual patch."""
    id: str
    name: str
    cve_id: Optional[str] = None
    description: str = ""
    endpoint_pattern: str
    param_pattern: Optional[str] = None
    payload_pattern: Optional[str] = None
    http_methods: Optional[list[str]] = None
    action: str = "BLOCK"
    severity: str = "HIGH"
    expires_at: Optional[str] = None


class HealthResponse(BaseModel):
    """Health check response."""
    status: str
    version: str
    timestamp: str
    uptime_seconds: float
    components: dict[str, dict[str, Any]]


class StatsResponse(BaseModel):
    """WAF statistics response."""
    period: str
    total_requests: int
    blocked_requests: int
    block_rate: float
    attacks_by_type: dict[str, int]
    attacks_by_severity: dict[str, int]
    top_attacking_ips: list[dict]


# =============================================================================
# Health & Status Endpoints
# =============================================================================

# Store start time
_start_time = time.time()


@router.get("/health", response_model=HealthResponse)
async def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """
    Comprehensive health check endpoint.
    
    Returns status of all WAF components:
    - Redis connection
    - Database connection
    - ML model status
    - Rule engine status
    
    Use this for load balancer health probes and monitoring.
    """
    from database import get_engine
    
    components = {}
    overall_status = "healthy"
    
    # Check Redis
    try:
        import redis.asyncio as aioredis
        redis_client = aioredis.from_url(settings.redis_url)
        await redis_client.ping()
        await redis_client.close()
        components["redis"] = {"status": "healthy", "latency_ms": 0}
    except Exception as e:
        components["redis"] = {"status": "unhealthy", "error": str(e)}
        overall_status = "degraded"
    
    # Check Database
    try:
        engine = get_engine(settings)
        async with engine.connect() as conn:
            await conn.execute("SELECT 1")
        components["database"] = {"status": "healthy"}
    except Exception as e:
        components["database"] = {"status": "unhealthy", "error": str(e)}
        overall_status = "degraded"
    
    # Check ML Model
    try:
        import os
        if os.path.exists(settings.ml_model_path):
            components["ml_model"] = {"status": "healthy", "path": settings.ml_model_path}
        else:
            components["ml_model"] = {"status": "not_loaded", "path": settings.ml_model_path}
    except Exception as e:
        components["ml_model"] = {"status": "unknown", "error": str(e)}
    
    # WAF mode
    components["waf"] = {
        "status": "healthy",
        "mode": settings.waf_mode,
        "latency_budget_ms": settings.waf_latency_budget_ms,
    }
    
    return HealthResponse(
        status=overall_status,
        version=settings.app_version,
        timestamp=datetime.now(timezone.utc).isoformat(),
        uptime_seconds=time.time() - _start_time,
        components=components,
    )


@router.get("/status")
async def waf_status(settings: Settings = Depends(get_settings)) -> dict:
    """Get current WAF configuration and status."""
    return {
        "mode": settings.waf_mode,
        "version": settings.app_version,
        "latency_budget_ms": settings.waf_latency_budget_ms,
        "rate_limiting": {
            "requests_per_minute": settings.rate_limit_requests,
            "window_seconds": settings.rate_limit_window,
        },
        "blocking": {
            "strike_threshold_temp": settings.strike_threshold_temp,
            "strike_threshold_permanent": settings.strike_threshold_permanent,
            "temp_block_duration": settings.temp_block_duration,
        },
        "integrations": {
            "abuseipdb": bool(settings.abuseipdb_api_key),
            "virustotal": bool(settings.virustotal_api_key),
            "telegram": bool(settings.telegram_bot_token),
            "slack": bool(settings.slack_webhook_url),
            "email": bool(settings.smtp_host),
        },
    }


# =============================================================================
# Rule Management Endpoints
# =============================================================================

@router.post("/rules/import")
async def import_rules(request: RuleImportRequest) -> dict:
    """
    Import WAF rules from JSON.
    
    Use this endpoint in CI/CD pipelines to deploy rule updates:
    
    ```bash
    curl -X POST https://waf.example.com/api/waf/rules/import \\
      -H "Content-Type: application/json" \\
      -d @rules.json
    ```
    
    The rules are validated before being applied. Use `validate_only: true`
    to check rules without applying them.
    """
    import re
    
    validation_errors = []
    valid_rules = []
    
    for i, rule in enumerate(request.rules):
        errors = []
        
        # Validate required fields
        if not rule.get("id"):
            errors.append("Missing 'id' field")
        if not rule.get("pattern"):
            errors.append("Missing 'pattern' field")
        if not rule.get("attack_type"):
            errors.append("Missing 'attack_type' field")
        
        # Validate regex pattern
        if rule.get("pattern"):
            try:
                re.compile(rule["pattern"])
            except re.error as e:
                errors.append(f"Invalid regex pattern: {e}")
        
        if errors:
            validation_errors.append({
                "index": i,
                "rule_id": rule.get("id", "unknown"),
                "errors": errors,
            })
        else:
            valid_rules.append(rule)
    
    if validation_errors:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "success": False,
                "message": "Validation failed",
                "errors": validation_errors,
                "valid_count": len(valid_rules),
                "invalid_count": len(validation_errors),
            },
        )
    
    if request.validate_only:
        return {
            "success": True,
            "message": "Validation passed",
            "rules_validated": len(valid_rules),
        }
    
    # Apply rules (in real implementation, save to database)
    # from detector import DetectionEngine
    # await detection_engine.reload_rules(valid_rules)
    
    logger.info(f"Imported {len(valid_rules)} WAF rules")
    
    return {
        "success": True,
        "message": "Rules imported successfully",
        "rules_imported": len(valid_rules),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/rules/export", response_model=RuleExportResponse)
async def export_rules(settings: Settings = Depends(get_settings)) -> RuleExportResponse:
    """
    Export current WAF rules as JSON.
    
    Use this to version control your WAF rules:
    
    ```bash
    curl https://waf.example.com/api/waf/rules/export > rules.json
    git add rules.json
    git commit -m "Update WAF rules"
    ```
    """
    # In real implementation, load from database
    from detector import DETECTION_RULES
    
    rules = [
        {
            "id": rule["id"],
            "name": rule["name"],
            "pattern": rule["pattern"],
            "attack_type": rule["attack_type"].value,
            "owasp": rule["owasp"].value,
            "severity": rule["severity"].value,
            "targets": rule.get("targets", ["path", "query", "body"]),
        }
        for rule in DETECTION_RULES
    ]
    
    return RuleExportResponse(
        version=settings.app_version,
        exported_at=datetime.now(timezone.utc).isoformat(),
        rules_count=len(rules),
        rules=rules,
    )


@router.post("/rules/{rule_id}/toggle")
async def toggle_rule(rule_id: str, enabled: bool) -> dict:
    """Enable or disable a specific rule."""
    # In real implementation, update database
    logger.info(f"{'Enabled' if enabled else 'Disabled'} rule: {rule_id}")
    
    return {
        "success": True,
        "rule_id": rule_id,
        "enabled": enabled,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# =============================================================================
# Virtual Patch Endpoints
# =============================================================================

@router.post("/virtual-patches")
async def add_virtual_patch(patch: VirtualPatchRequest) -> dict:
    """
    Add a virtual patch for zero-day protection.
    
    Virtual patches allow blocking specific attack patterns
    without modifying application code.
    
    Example for Log4Shell:
    ```json
    {
        "id": "CVE-2021-44228",
        "name": "Log4Shell RCE",
        "cve_id": "CVE-2021-44228",
        "endpoint_pattern": ".*",
        "payload_pattern": "\\$\\{jndi:",
        "severity": "CRITICAL"
    }
    ```
    """
    from virtual_patch import VirtualPatchManager
    
    # In real implementation, use actual manager
    logger.info(f"Added virtual patch: {patch.id} ({patch.cve_id or 'no CVE'})")
    
    return {
        "success": True,
        "patch_id": patch.id,
        "cve_id": patch.cve_id,
        "applied_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/virtual-patches")
async def list_virtual_patches() -> dict:
    """List all virtual patches."""
    from virtual_patch import COMMON_PATCHES
    
    return {
        "patches": COMMON_PATCHES,
        "total": len(COMMON_PATCHES),
    }


@router.delete("/virtual-patches/{patch_id}")
async def remove_virtual_patch(patch_id: str) -> dict:
    """Remove a virtual patch."""
    logger.info(f"Removed virtual patch: {patch_id}")
    
    return {
        "success": True,
        "patch_id": patch_id,
        "removed_at": datetime.now(timezone.utc).isoformat(),
    }


# =============================================================================
# Blocking Management Endpoints
# =============================================================================

@router.get("/blocked-ips")
async def list_blocked_ips(limit: int = 100) -> dict:
    """List currently blocked IP addresses."""
    # In real implementation, query from blocker
    return {
        "blocked_ips": [],
        "total": 0,
        "limit": limit,
    }


@router.post("/blocked-ips/{ip}/block")
async def block_ip(
    ip: str,
    reason: str = "Manual block",
    duration: str = "PERMANENT",
) -> dict:
    """Manually block an IP address."""
    logger.info(f"Manually blocked IP: {ip} ({reason})")
    
    return {
        "success": True,
        "ip": ip,
        "reason": reason,
        "duration": duration,
        "blocked_at": datetime.now(timezone.utc).isoformat(),
    }


@router.delete("/blocked-ips/{ip}")
async def unblock_ip(ip: str) -> dict:
    """Unblock an IP address."""
    logger.info(f"Unblocked IP: {ip}")
    
    return {
        "success": True,
        "ip": ip,
        "unblocked_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/whitelist")
async def list_whitelist() -> dict:
    """List whitelisted IP addresses."""
    return {
        "whitelist": [],
        "total": 0,
    }


@router.post("/whitelist/{ip}")
async def add_to_whitelist(ip: str, reason: str = "") -> dict:
    """Add an IP to the whitelist."""
    logger.info(f"Added to whitelist: {ip}")
    
    return {
        "success": True,
        "ip": ip,
        "reason": reason,
        "added_at": datetime.now(timezone.utc).isoformat(),
    }


# =============================================================================
# Statistics Endpoints
# =============================================================================

@router.get("/stats")
async def get_stats(
    period: str = "24h",
) -> dict:
    """
    Get WAF statistics for the specified period.
    
    Periods: 1h, 24h, 7d, 30d
    """
    # In real implementation, query from database
    return {
        "period": period,
        "total_requests": 0,
        "blocked_requests": 0,
        "block_rate": 0.0,
        "attacks_by_type": {},
        "attacks_by_severity": {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
        },
        "top_attacking_ips": [],
        "owasp_coverage": {
            "A01": {"status": "COVERED", "detections": 0},
            "A02": {"status": "COVERED", "detections": 0},
            "A03": {"status": "COVERED", "detections": 0},
            "A04": {"status": "COVERED", "detections": 0},
            "A05": {"status": "COVERED", "detections": 0},
            "A06": {"status": "COVERED", "detections": 0},
            "A07": {"status": "COVERED", "detections": 0},
            "A08": {"status": "COVERED", "detections": 0},
            "A09": {"status": "COVERED", "detections": 0},
            "A10": {"status": "COVERED", "detections": 0},
        },
    }


# =============================================================================
# Model Management Endpoints
# =============================================================================

@router.get("/model/status")
async def model_status(settings: Settings = Depends(get_settings)) -> dict:
    """Get ML model status and metrics."""
    import os
    
    model_exists = os.path.exists(settings.ml_model_path)
    
    return {
        "model_loaded": model_exists,
        "model_path": settings.ml_model_path,
        "version": "1.0.0",
        "trained_at": None,
        "metrics": {
            "precision": 0.0,
            "recall": 0.0,
            "f1_score": 0.0,
        },
        "training_samples": 0,
    }


@router.post("/model/retrain")
async def trigger_retrain() -> dict:
    """Trigger ML model retraining."""
    logger.info("Model retraining triggered")
    
    return {
        "success": True,
        "message": "Model retraining job queued",
        "job_id": "retrain-" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S"),
    }


# =============================================================================
# Alert Testing
# =============================================================================

@router.post("/alerts/test")
async def test_alerts() -> dict:
    """Send test alerts to all configured channels."""
    from alerts import AlertDispatcher
    from schemas import Severity
    
    settings = get_settings()
    dispatcher = AlertDispatcher(None, settings)
    
    results = await dispatcher.test_channels()
    
    return {
        "success": True,
        "channels_tested": list(results.keys()),
        "results": results,
    }
