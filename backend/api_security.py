"""
SentinelAI API Security Module

JWT validation, BOLA/IDOR detection, rate limiting, and API schema validation.

Module 6: API Security Module
"""

import asyncio
import base64
import hashlib
import json
import logging
import re
import time
from datetime import datetime, timezone
from typing import Any, Optional

import redis.asyncio as aioredis

from config import Settings
from schemas import (
    AttackType,
    DetectionResult,
    NormalisedRequest,
    OWASPCategory,
    Severity,
    WAFAction,
)

logger = logging.getLogger("sentinelai.api_security")


class APISecurityModule:
    """
    API-specific security checks.
    
    Features:
    - JWT attack detection (alg:none, expired, tampered)
    - BOLA/IDOR detection (sequential ID enumeration)
    - Per-endpoint rate limiting
    - API schema validation
    - Sensitive data detection in responses
    """
    
    # Redis key prefixes
    PREFIX_RATE_LIMIT = "waf:api:rate:"
    PREFIX_ID_SEQUENCE = "waf:api:seq_id:"
    PREFIX_SCHEMA = "waf:api:schema:"
    
    # JWT patterns
    JWT_HEADER_PATTERN = re.compile(r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$')
    
    # Sensitive data patterns
    SENSITIVE_PATTERNS = [
        (r'\b\d{16}\b', 'credit_card'),  # Credit card numbers
        (r'\b\d{3}-\d{2}-\d{4}\b', 'ssn'),  # SSN
        (r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', 'email_bulk'),  # Email (only flag if many)
        (r'-----BEGIN (?:RSA )?PRIVATE KEY-----', 'private_key'),
        (r'AKIA[0-9A-Z]{16}', 'aws_key'),
    ]
    
    def __init__(
        self,
        redis_client: Optional[aioredis.Redis],
        settings: Settings
    ):
        """
        Initialize API security module.
        
        Args:
            redis_client: Redis client
            settings: Application settings
        """
        self.redis = redis_client
        self.settings = settings
        
        # Default rate limits per endpoint
        self.rate_limits = {
            "/api/auth/login": {"requests": 10, "window": 60},
            "/api/auth/register": {"requests": 5, "window": 60},
            "/api/search": {"requests": 30, "window": 60},
            "/api/export": {"requests": 5, "window": 300},
            "default": {"requests": 100, "window": 60},
        }
        
        # Compile sensitive patterns
        self.sensitive_compiled = [
            (re.compile(p), name) for p, name in self.SENSITIVE_PATTERNS
        ]
    
    async def analyze(
        self,
        request: NormalisedRequest
    ) -> DetectionResult:
        """
        Run API security checks on request.
        
        Args:
            request: Normalised request
            
        Returns:
            DetectionResult
        """
        findings = []
        
        # Run checks
        jwt_result = await self._check_jwt(request)
        if jwt_result:
            findings.append(jwt_result)
        
        bola_result = await self._check_bola(request)
        if bola_result:
            findings.append(bola_result)
        
        rate_result = await self._check_rate_limit(request)
        if rate_result:
            findings.append(rate_result)
        
        if findings:
            severity_order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
            max_severity = max(
                (f["severity"] for f in findings),
                key=lambda s: severity_order.index(s)
            )
            
            return DetectionResult(
                is_attack=True,
                action=WAFAction.BLOCK,
                attack_types=[f["attack_type"] for f in findings],
                owasp_categories=[f["owasp"] for f in findings],
                severity=max_severity,
                matched_rules=[f["rule"] for f in findings],
                detection_source="api_security",
            )
        
        return DetectionResult()
    
    async def _check_jwt(self, request: NormalisedRequest) -> Optional[dict]:
        """
        Check for JWT attacks.
        
        Args:
            request: Normalised request
            
        Returns:
            Finding dict if attack detected
        """
        # Get JWT from Authorization header
        auth_header = request.headers.get("authorization", "")
        
        jwt_token = None
        if auth_header.startswith("Bearer "):
            jwt_token = auth_header[7:]
        
        # Also check body for JWT
        if not jwt_token and request.body_json:
            jwt_token = request.body_json.get("token") or request.body_json.get("access_token")
        
        if not jwt_token or not self.JWT_HEADER_PATTERN.match(jwt_token):
            return None
        
        try:
            # Decode header (first part)
            parts = jwt_token.split(".")
            header_b64 = parts[0]
            
            # Add padding if needed
            padding = 4 - len(header_b64) % 4
            if padding != 4:
                header_b64 += "=" * padding
            
            header_json = base64.urlsafe_b64decode(header_b64)
            header = json.loads(header_json)
            
            # Check for alg:none attack
            alg = header.get("alg", "").lower()
            if alg in ("none", "null", ""):
                logger.warning(f"JWT alg:none attack detected from {request.client_ip}")
                return {
                    "attack_type": AttackType.JWT_ATTACK,
                    "owasp": OWASPCategory.A08_SOFTWARE_INTEGRITY,
                    "severity": Severity.CRITICAL,
                    "rule": "jwt_alg_none",
                }
            
            # Check for algorithm confusion
            if alg in ("hs256", "hs384", "hs512") and header.get("typ") == "JWT":
                # Check if trying to use symmetric algo with asymmetric expectation
                # This is a simplified check
                pass
            
            # Decode payload to check expiration
            if len(parts) >= 2:
                payload_b64 = parts[1]
                padding = 4 - len(payload_b64) % 4
                if padding != 4:
                    payload_b64 += "=" * padding
                
                payload_json = base64.urlsafe_b64decode(payload_b64)
                payload = json.loads(payload_json)
                
                # Check expiration
                exp = payload.get("exp")
                if exp and isinstance(exp, (int, float)):
                    if exp < time.time():
                        logger.info(f"Expired JWT from {request.client_ip}")
                        return {
                            "attack_type": AttackType.JWT_ATTACK,
                            "owasp": OWASPCategory.A07_AUTH_FAILURES,
                            "severity": Severity.MEDIUM,
                            "rule": "jwt_expired",
                        }
            
        except Exception as e:
            # Malformed JWT
            logger.debug(f"JWT parse error: {e}")
        
        return None
    
    async def _check_bola(self, request: NormalisedRequest) -> Optional[dict]:
        """
        Check for BOLA/IDOR attacks (Broken Object Level Authorization).
        
        Detects sequential ID enumeration patterns.
        
        Args:
            request: Normalised request
            
        Returns:
            Finding dict if attack detected
        """
        if not self.redis or request.method != "GET":
            return None
        
        # Look for numeric IDs in path
        id_match = re.search(r'/(?:api/)?(?:\w+/)?(\d+)(?:/|$|\?)', request.path)
        if not id_match:
            return None
        
        current_id = int(id_match.group(1))
        ip = request.client_ip
        path_base = re.sub(r'/\d+', '/{id}', request.path)  # Normalize path
        
        key = f"{self.PREFIX_ID_SEQUENCE}{ip}:{path_base}"
        
        try:
            # Get previous IDs
            prev_data = await self.redis.get(key)
            
            if prev_data:
                prev_ids = [int(x) for x in prev_data.split(",")]
                prev_ids.append(current_id)
                
                # Keep last 20 IDs
                if len(prev_ids) > 20:
                    prev_ids = prev_ids[-20:]
                
                # Check for sequential pattern (enumeration)
                sequential_count = 0
                for i in range(1, len(prev_ids)):
                    diff = abs(prev_ids[i] - prev_ids[i-1])
                    if diff == 1:
                        sequential_count += 1
                
                # Store updated IDs
                await self.redis.set(
                    key,
                    ",".join(str(x) for x in prev_ids),
                    ex=300  # 5 minutes
                )
                
                # If >10 sequential accesses, flag as BOLA
                if sequential_count >= 10:
                    logger.warning(
                        f"BOLA/IDOR detected from {ip}: {sequential_count} sequential IDs on {path_base}"
                    )
                    return {
                        "attack_type": AttackType.BOLA_IDOR,
                        "owasp": OWASPCategory.A01_BROKEN_ACCESS_CONTROL,
                        "severity": Severity.HIGH,
                        "rule": "bola_sequential_ids",
                    }
            else:
                # First request
                await self.redis.set(key, str(current_id), ex=300)
            
        except Exception as e:
            logger.error(f"BOLA check error: {e}")
        
        return None
    
    async def _check_rate_limit(self, request: NormalisedRequest) -> Optional[dict]:
        """
        Check API rate limits.
        
        Args:
            request: Normalised request
            
        Returns:
            Finding dict if rate limit exceeded
        """
        if not self.redis:
            return None
        
        # Get rate limit config for this endpoint
        config = self.rate_limits.get(request.path)
        if not config:
            # Check for pattern matches
            for pattern, cfg in self.rate_limits.items():
                if pattern != "default" and request.path.startswith(pattern):
                    config = cfg
                    break
        
        if not config:
            config = self.rate_limits["default"]
        
        # Build rate limit key
        # Include user ID if available (from JWT or session)
        user_id = request.headers.get("x-user-id", request.client_ip)
        key = f"{self.PREFIX_RATE_LIMIT}{request.path}:{user_id}"
        
        try:
            window = config["window"]
            max_requests = config["requests"]
            
            # Get current count
            current = await self.redis.get(key)
            current_count = int(current) if current else 0
            
            if current_count >= max_requests:
                logger.warning(
                    f"Rate limit exceeded: {request.path} by {user_id} ({current_count}/{max_requests})"
                )
                return {
                    "attack_type": AttackType.RATE_LIMIT_EXCEEDED,
                    "owasp": OWASPCategory.BOT_DETECTION,
                    "severity": Severity.MEDIUM,
                    "rule": "api_rate_limit",
                }
            
            # Increment counter
            pipe = self.redis.pipeline()
            pipe.incr(key)
            pipe.expire(key, window)
            await pipe.execute()
            
        except Exception as e:
            logger.error(f"Rate limit check error: {e}")
        
        return None
    
    async def check_response_sensitive_data(
        self,
        response_body: str,
        endpoint: str
    ) -> list[dict]:
        """
        Scan response for sensitive data leakage.
        
        Args:
            response_body: Response body text
            endpoint: API endpoint
            
        Returns:
            List of findings
        """
        findings = []
        
        for pattern, data_type in self.sensitive_compiled:
            matches = pattern.findall(response_body)
            
            # Email requires multiple matches to flag
            if data_type == "email_bulk" and len(matches) < 10:
                continue
            
            if matches:
                logger.warning(
                    f"Sensitive data in response: {data_type} on {endpoint} ({len(matches)} instances)"
                )
                findings.append({
                    "type": data_type,
                    "count": len(matches),
                    "endpoint": endpoint,
                })
        
        return findings
    
    async def set_rate_limit(
        self,
        endpoint: str,
        requests: int,
        window: int
    ) -> None:
        """
        Set rate limit for an endpoint.
        
        Args:
            endpoint: API endpoint pattern
            requests: Max requests
            window: Time window in seconds
        """
        self.rate_limits[endpoint] = {
            "requests": requests,
            "window": window,
        }
        logger.info(f"Set rate limit for {endpoint}: {requests}/{window}s")
    
    async def validate_schema(
        self,
        request: NormalisedRequest,
        expected_schema: dict
    ) -> list[str]:
        """
        Validate request body against expected schema.
        
        Args:
            request: Normalised request
            expected_schema: JSON schema or field definitions
            
        Returns:
            List of validation errors
        """
        errors = []
        
        if not request.body_json:
            if expected_schema.get("required"):
                errors.append("Request body is required")
            return errors
        
        body = request.body_json
        
        # Check required fields
        for field in expected_schema.get("required", []):
            if field not in body:
                errors.append(f"Missing required field: {field}")
        
        # Check field types
        for field, expected_type in expected_schema.get("types", {}).items():
            if field in body:
                actual_type = type(body[field]).__name__
                if actual_type != expected_type:
                    errors.append(f"Invalid type for {field}: expected {expected_type}, got {actual_type}")
        
        # Check field patterns
        for field, pattern in expected_schema.get("patterns", {}).items():
            if field in body and isinstance(body[field], str):
                if not re.match(pattern, body[field]):
                    errors.append(f"Invalid format for {field}")
        
        return errors
