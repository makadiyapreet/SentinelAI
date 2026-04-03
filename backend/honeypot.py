"""
SentinelAI Honeypot Module

Decoy endpoints and canary tokens for attacker detection.

Module 14: Honeypot Traps
"""

import asyncio
import logging
import re
from datetime import datetime, timezone
from typing import Optional
from uuid import uuid4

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

logger = logging.getLogger("sentinelai.honeypot")


# Default honeypot endpoints
DEFAULT_HONEYPOTS = [
    # Admin panels
    {"path": "/admin-secret", "type": "admin", "severity": Severity.CRITICAL},
    {"path": "/wp-admin", "type": "wordpress", "severity": Severity.HIGH},
    {"path": "/wp-login.php", "type": "wordpress", "severity": Severity.HIGH},
    {"path": "/administrator", "type": "admin", "severity": Severity.HIGH},
    {"path": "/admin-test", "type": "admin", "severity": Severity.CRITICAL},
    {"path": "/phpmyadmin", "type": "database", "severity": Severity.CRITICAL},
    {"path": "/pma", "type": "database", "severity": Severity.CRITICAL},
    {"path": "/mysql", "type": "database", "severity": Severity.CRITICAL},
    
    # Config files
    {"path": "/.env", "type": "config", "severity": Severity.CRITICAL},
    {"path": "/.git/config", "type": "git", "severity": Severity.CRITICAL},
    {"path": "/.git/HEAD", "type": "git", "severity": Severity.CRITICAL},
    {"path": "/config.php", "type": "config", "severity": Severity.HIGH},
    {"path": "/wp-config.php", "type": "config", "severity": Severity.CRITICAL},
    {"path": "/web.config", "type": "config", "severity": Severity.HIGH},
    {"path": "/.htaccess", "type": "config", "severity": Severity.MEDIUM},
    
    # Backup files
    {"path": "/backup.zip", "type": "backup", "severity": Severity.HIGH},
    {"path": "/backup.sql", "type": "backup", "severity": Severity.CRITICAL},
    {"path": "/db_backup.sql", "type": "backup", "severity": Severity.CRITICAL},
    {"path": "/database.sql", "type": "backup", "severity": Severity.CRITICAL},
    
    # Debug endpoints
    {"path": "/api-debug", "type": "debug", "severity": Severity.MEDIUM},
    {"path": "/server-status", "type": "debug", "severity": Severity.MEDIUM},
    {"path": "/phpinfo.php", "type": "debug", "severity": Severity.HIGH},
    {"path": "/debug", "type": "debug", "severity": Severity.MEDIUM},
    {"path": "/test", "type": "debug", "severity": Severity.LOW},
    {"path": "/actuator", "type": "debug", "severity": Severity.HIGH},
    {"path": "/actuator/env", "type": "debug", "severity": Severity.CRITICAL},
    
    # API keys / secrets
    {"path": "/api/keys", "type": "secrets", "severity": Severity.CRITICAL},
    {"path": "/.aws/credentials", "type": "secrets", "severity": Severity.CRITICAL},
    {"path": "/id_rsa", "type": "secrets", "severity": Severity.CRITICAL},
    {"path": "/.ssh/id_rsa", "type": "secrets", "severity": Severity.CRITICAL},
]


class HoneypotManager:
    """
    Honeypot endpoint and canary token manager.
    
    Features:
    - Decoy endpoint detection
    - Canary token generation and tracking
    - Instant IP blocking on honeypot access
    - Full request logging
    """
    
    PREFIX_HONEYPOT_HIT = "waf:honeypot:hit:"
    PREFIX_CANARY = "waf:canary:"
    
    def __init__(
        self,
        redis_client: Optional[aioredis.Redis],
        settings: Settings
    ):
        """
        Initialize honeypot manager.
        
        Args:
            redis_client: Redis client
            settings: Application settings
        """
        self.redis = redis_client
        self.settings = settings
        
        # Build honeypot pattern matcher
        self.honeypots = DEFAULT_HONEYPOTS.copy()
        self.honeypot_patterns = self._compile_patterns()
    
    def _compile_patterns(self) -> list[tuple[re.Pattern, dict]]:
        """Compile honeypot path patterns."""
        patterns = []
        for hp in self.honeypots:
            # Escape special regex chars but allow wildcards
            path = re.escape(hp["path"])
            pattern = re.compile(f"^{path}(?:/.*)?$", re.IGNORECASE)
            patterns.append((pattern, hp))
        return patterns
    
    async def check_honeypot(
        self,
        request: NormalisedRequest
    ) -> Optional[DetectionResult]:
        """
        Check if request targets a honeypot endpoint.
        
        Args:
            request: Normalised request data
            
        Returns:
            DetectionResult if honeypot hit, None otherwise
        """
        path = request.path.lower()
        
        for pattern, honeypot in self.honeypot_patterns:
            if pattern.match(path):
                logger.critical(
                    f"HONEYPOT HIT | IP: {request.client_ip} | "
                    f"Path: {request.path} | Type: {honeypot['type']}"
                )
                
                # Record hit
                await self._record_hit(request, honeypot)
                
                return DetectionResult(
                    is_attack=True,
                    action=WAFAction.BLOCK,
                    attack_types=[AttackType.HONEYPOT_ACCESS],
                    owasp_categories=[OWASPCategory.HONEYPOT],
                    severity=honeypot["severity"],
                    matched_rules=[f"honeypot:{honeypot['type']}"],
                    matched_patterns=[honeypot["path"]],
                    detection_source="honeypot",
                )
        
        return None
    
    async def _record_hit(
        self,
        request: NormalisedRequest,
        honeypot: dict
    ) -> None:
        """Record honeypot hit."""
        if not self.redis:
            return
        
        try:
            key = f"{self.PREFIX_HONEYPOT_HIT}{request.request_id}"
            
            hit_data = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "ip": request.client_ip,
                "path": request.path,
                "honeypot_type": honeypot["type"],
                "method": request.method,
                "user_agent": request.user_agent,
                "headers": str(request.headers)[:1000],
                "body": request.body_text[:1000] if request.body_text else "",
            }
            
            await self.redis.hset(key, mapping=hit_data)
            await self.redis.expire(key, 86400 * 30)  # 30 days
            
            # Add to hit list
            await self.redis.lpush(
                "waf:honeypot:hits",
                f"{request.client_ip}:{request.path}:{datetime.now(timezone.utc).isoformat()}"
            )
            await self.redis.ltrim("waf:honeypot:hits", 0, 9999)
            
        except Exception as e:
            logger.error(f"Failed to record honeypot hit: {e}")
    
    async def add_honeypot(
        self,
        path: str,
        honeypot_type: str,
        severity: Severity = Severity.HIGH
    ) -> bool:
        """
        Add a new honeypot endpoint.
        
        Args:
            path: URL path to trap
            honeypot_type: Type classification
            severity: Alert severity
            
        Returns:
            True if added successfully
        """
        honeypot = {
            "path": path,
            "type": honeypot_type,
            "severity": severity,
        }
        
        self.honeypots.append(honeypot)
        
        # Recompile patterns
        pattern = re.compile(f"^{re.escape(path)}(?:/.*)?$", re.IGNORECASE)
        self.honeypot_patterns.append((pattern, honeypot))
        
        logger.info(f"Added honeypot: {path} ({honeypot_type})")
        return True
    
    async def generate_canary_token(
        self,
        token_type: str,
        description: str = ""
    ) -> dict:
        """
        Generate a canary token for detection.
        
        Token types:
        - api_key: Fake API key
        - db_credential: Fake database credentials
        - aws_key: Fake AWS access key
        
        Args:
            token_type: Type of canary token
            description: Description for tracking
            
        Returns:
            Dict with token details
        """
        token_id = str(uuid4())[:8]
        
        if token_type == "api_key":
            token_value = f"sk_live_sentinel_{uuid4().hex}"
        elif token_type == "db_credential":
            token_value = f"postgresql://admin:canary_{uuid4().hex[:16]}@localhost/production"
        elif token_type == "aws_key":
            token_value = f"AKIASENTINEL{uuid4().hex[:16].upper()}"
        else:
            token_value = f"canary_{uuid4().hex}"
        
        canary = {
            "id": token_id,
            "type": token_type,
            "value": token_value,
            "description": description,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "triggered_count": 0,
        }
        
        # Store in Redis
        if self.redis:
            try:
                key = f"{self.PREFIX_CANARY}{token_id}"
                await self.redis.hset(key, mapping={
                    k: str(v) for k, v in canary.items()
                })
                
                # Also index by value for lookup
                await self.redis.set(
                    f"{self.PREFIX_CANARY}value:{token_value}",
                    token_id
                )
            except Exception as e:
                logger.error(f"Failed to store canary token: {e}")
        
        logger.info(f"Generated canary token: {token_id} ({token_type})")
        return canary
    
    async def check_canary_token(self, text: str) -> Optional[dict]:
        """
        Check if text contains a canary token.
        
        Args:
            text: Text to search
            
        Returns:
            Canary token details if found
        """
        if not self.redis:
            return None
        
        # Check for common canary patterns
        patterns = [
            r"sk_live_sentinel_[a-f0-9]{32}",
            r"canary_[a-f0-9]{32}",
            r"AKIASENTINEL[A-Z0-9]{16}",
        ]
        
        for pattern in patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                token_value = match.group(0)
                
                # Look up token
                try:
                    token_id = await self.redis.get(
                        f"{self.PREFIX_CANARY}value:{token_value}"
                    )
                    
                    if token_id:
                        key = f"{self.PREFIX_CANARY}{token_id}"
                        token_data = await self.redis.hgetall(key)
                        
                        if token_data:
                            # Increment trigger count
                            await self.redis.hincrby(key, "triggered_count", 1)
                            await self.redis.hset(
                                key,
                                "last_triggered",
                                datetime.now(timezone.utc).isoformat()
                            )
                            
                            logger.critical(
                                f"CANARY TOKEN TRIGGERED | ID: {token_id} | "
                                f"Type: {token_data.get('type')}"
                            )
                            
                            return dict(token_data)
                            
                except Exception as e:
                    logger.error(f"Canary check error: {e}")
        
        return None
    
    async def get_honeypot_stats(self) -> dict:
        """
        Get honeypot hit statistics.
        
        Returns:
            Dict with statistics
        """
        if not self.redis:
            return {}
        
        try:
            # Get recent hits
            hits = await self.redis.lrange("waf:honeypot:hits", 0, 99)
            
            # Count by type
            type_counts = {}
            ip_counts = {}
            
            for hit in hits:
                parts = hit.split(":")
                if len(parts) >= 2:
                    ip = parts[0]
                    ip_counts[ip] = ip_counts.get(ip, 0) + 1
            
            return {
                "total_hits": len(hits),
                "unique_ips": len(ip_counts),
                "top_ips": dict(sorted(
                    ip_counts.items(),
                    key=lambda x: x[1],
                    reverse=True
                )[:10]),
                "active_honeypots": len(self.honeypots),
            }
            
        except Exception as e:
            logger.error(f"Failed to get honeypot stats: {e}")
            return {}
    
    def get_honeypot_response(self, honeypot_type: str) -> tuple[int, dict]:
        """
        Get a fake response for honeypot endpoints.
        
        Args:
            honeypot_type: Type of honeypot
            
        Returns:
            Tuple of (status_code, response_body)
        """
        if honeypot_type == "config":
            # Return fake config that looks enticing
            return 200, {
                "database": {
                    "host": "localhost",
                    "user": "admin",
                    "password": f"canary_{uuid4().hex[:16]}",
                    "database": "production"
                },
                "api_key": f"sk_live_sentinel_{uuid4().hex}",
            }
        
        elif honeypot_type == "admin":
            # Return fake admin login
            return 200, {
                "login": "/admin/login",
                "api": "/admin/api/v1",
                "version": "2.4.1",
            }
        
        elif honeypot_type == "debug":
            # Return fake debug info
            return 200, {
                "php_version": "8.1.0",
                "server": "Apache/2.4.51",
                "database": "MySQL 8.0",
                "debug_mode": True,
            }
        
        # Default: 404
        return 404, {"error": "Not found"}
