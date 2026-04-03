"""
SentinelAI Behavioral Analysis Module

Bot detection, brute force prevention, credential stuffing detection,
scraping detection, and slowloris attack detection.

Module 5: Behavioral Analysis & Bot Detection
"""

import asyncio
import hashlib
import logging
import re
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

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

logger = logging.getLogger("sentinelai.behavior")


# Known bad user agents (security scanners, bots)
BAD_USER_AGENTS = [
    "sqlmap", "nikto", "nmap", "masscan", "zgrab", "nessus", "openvas",
    "acunetix", "burp", "owasp", "zap", "w3af", "wpscan", "joomscan",
    "dirbuster", "gobuster", "ffuf", "nuclei", "hydra", "medusa",
    "whatweb", "wfuzz", "skipfish", "arachni", "vega", "grabber",
    "python-requests", "python-urllib", "curl/", "wget/", "libwww-perl",
    "scrapy", "httpclient", "java/", "okhttp", "go-http-client",
]

# Login endpoint patterns
LOGIN_PATTERNS = [
    r"/(?:api/)?(?:auth/)?login",
    r"/(?:api/)?(?:auth/)?signin",
    r"/(?:api/)?(?:auth/)?authenticate",
    r"/(?:api/)?user/login",
    r"/(?:api/)?session",
    r"/oauth/token",
    r"/wp-login\.php",
    r"/administrator",
]


@dataclass
class BehaviorEvent:
    """Represents a behavioral event."""
    event_type: str
    ip: str
    timestamp: datetime
    details: dict


class BehaviorAnalyzer:
    """
    Behavioral analysis engine for detecting:
    - Bot activity (high request rates)
    - Brute force attacks (login failures)
    - Credential stuffing (same password across users)
    - Web scraping (sequential access patterns)
    - Slowloris attacks (slow/incomplete requests)
    - Bad user agents (known scanners)
    - Session fixation attempts
    """
    
    # Redis key prefixes
    PREFIX_REQUEST_COUNT = "waf:behavior:req_count:"
    PREFIX_LOGIN_ATTEMPTS = "waf:behavior:login:"
    PREFIX_PASSWORD_HASH = "waf:behavior:pwd_hash:"
    PREFIX_SEQUENTIAL_ACCESS = "waf:behavior:seq:"
    PREFIX_SLOW_CONNECTIONS = "waf:behavior:slow:"
    
    # Thresholds
    BOT_THRESHOLD_PER_MIN = 100  # requests/minute
    BRUTE_FORCE_THRESHOLD = 5  # failed logins
    BRUTE_FORCE_WINDOW = 120  # seconds
    CREDENTIAL_STUFFING_THRESHOLD = 10  # unique usernames
    CREDENTIAL_STUFFING_WINDOW = 600  # seconds
    SCRAPING_THRESHOLD = 50  # sequential requests
    SCRAPING_WINDOW = 300  # seconds
    SLOWLORIS_THRESHOLD = 30  # seconds for incomplete request
    
    def __init__(self, redis_client: Optional[aioredis.Redis], settings: Settings):
        """
        Initialize behavior analyzer.
        
        Args:
            redis_client: Redis client instance
            settings: Application settings
        """
        self.redis = redis_client
        self.settings = settings
        
        # Compile login patterns
        self.login_patterns = [re.compile(p, re.IGNORECASE) for p in LOGIN_PATTERNS]
        
        # Compile bad user agent patterns
        self.bad_ua_patterns = [re.compile(re.escape(ua), re.IGNORECASE) for ua in BAD_USER_AGENTS]
    
    async def analyze(self, request: NormalisedRequest) -> DetectionResult:
        """
        Analyze request for behavioral anomalies.
        
        Args:
            request: Normalised request data
            
        Returns:
            DetectionResult with behavioral findings
        """
        findings = []
        
        # Run all checks in parallel
        checks = await asyncio.gather(
            self._check_bot_activity(request),
            self._check_bad_user_agent(request),
            self._check_brute_force(request),
            self._check_scraping(request),
            self._check_session_fixation(request),
            return_exceptions=True,
        )
        
        for result in checks:
            if isinstance(result, dict) and result.get("detected"):
                findings.append(result)
            elif isinstance(result, Exception):
                logger.error(f"Behavior check error: {result}")
        
        # Build detection result
        if findings:
            # Get highest severity
            severity_order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
            max_severity = max(
                (f.get("severity", Severity.LOW) for f in findings),
                key=lambda s: severity_order.index(s)
            )
            
            attack_types = [f.get("attack_type") for f in findings if f.get("attack_type")]
            owasp_cats = [f.get("owasp") for f in findings if f.get("owasp")]
            flags = [f.get("flag", "") for f in findings]
            
            return DetectionResult(
                is_attack=True,
                action=WAFAction.BLOCK,
                attack_types=attack_types,
                owasp_categories=owasp_cats,
                severity=max_severity,
                behavioral_flags=flags,
                detection_source="behavioral_analysis",
            )
        
        return DetectionResult()
    
    async def _check_bot_activity(self, request: NormalisedRequest) -> dict:
        """
        Check for bot-like activity (high request rate).
        
        Args:
            request: Normalised request
            
        Returns:
            Detection result dict
        """
        if not self.redis:
            return {"detected": False}
        
        try:
            ip = request.client_ip
            key = f"{self.PREFIX_REQUEST_COUNT}{ip}"
            now = int(time.time())
            window_key = f"{key}:{now // 60}"  # Per-minute bucket
            
            # Increment counter
            count = await self.redis.incr(window_key)
            if count == 1:
                await self.redis.expire(window_key, 120)  # 2 minutes
            
            if count > self.BOT_THRESHOLD_PER_MIN:
                logger.warning(f"Bot activity detected: {ip} - {count} req/min")
                return {
                    "detected": True,
                    "attack_type": AttackType.BOT_ACTIVITY,
                    "owasp": OWASPCategory.BOT_DETECTION,
                    "severity": Severity.MEDIUM,
                    "flag": f"bot_activity:{count}_req_per_min",
                    "details": {"requests_per_minute": count},
                }
            
            return {"detected": False}
            
        except Exception as e:
            logger.error(f"Bot check error: {e}")
            return {"detected": False}
    
    async def _check_bad_user_agent(self, request: NormalisedRequest) -> dict:
        """
        Check for known bad user agents (scanners, bots).
        
        Args:
            request: Normalised request
            
        Returns:
            Detection result dict
        """
        user_agent = request.user_agent.lower()
        
        if not user_agent:
            # Missing user agent is suspicious
            return {
                "detected": True,
                "attack_type": AttackType.BAD_USER_AGENT,
                "owasp": OWASPCategory.BOT_DETECTION,
                "severity": Severity.LOW,
                "flag": "missing_user_agent",
            }
        
        for pattern in self.bad_ua_patterns:
            if pattern.search(user_agent):
                matched = pattern.pattern
                logger.warning(f"Bad user agent detected: {user_agent}")
                return {
                    "detected": True,
                    "attack_type": AttackType.BAD_USER_AGENT,
                    "owasp": OWASPCategory.A06_VULNERABLE_COMPONENTS,
                    "severity": Severity.HIGH,
                    "flag": f"bad_user_agent:{matched}",
                    "details": {"user_agent": user_agent, "matched": matched},
                }
        
        return {"detected": False}
    
    async def _check_brute_force(self, request: NormalisedRequest) -> dict:
        """
        Check for brute force login attempts.
        
        Args:
            request: Normalised request
            
        Returns:
            Detection result dict
        """
        if not self.redis:
            return {"detected": False}
        
        # Check if this is a login endpoint
        is_login = any(p.search(request.path) for p in self.login_patterns)
        
        if not is_login or request.method not in ("POST", "PUT"):
            return {"detected": False}
        
        try:
            ip = request.client_ip
            key = f"{self.PREFIX_LOGIN_ATTEMPTS}{ip}"
            now = time.time()
            
            # Add attempt with timestamp
            await self.redis.zadd(key, {str(now): now})
            
            # Remove old attempts outside window
            await self.redis.zremrangebyscore(key, 0, now - self.BRUTE_FORCE_WINDOW)
            
            # Set expiry
            await self.redis.expire(key, self.BRUTE_FORCE_WINDOW * 2)
            
            # Count attempts in window
            attempts = await self.redis.zcard(key)
            
            if attempts > self.BRUTE_FORCE_THRESHOLD:
                logger.warning(f"Brute force detected: {ip} - {attempts} attempts")
                return {
                    "detected": True,
                    "attack_type": AttackType.BRUTE_FORCE,
                    "owasp": OWASPCategory.A07_AUTH_FAILURES,
                    "severity": Severity.HIGH,
                    "flag": f"brute_force:{attempts}_attempts",
                    "details": {"attempts": attempts, "window_seconds": self.BRUTE_FORCE_WINDOW},
                }
            
            return {"detected": False}
            
        except Exception as e:
            logger.error(f"Brute force check error: {e}")
            return {"detected": False}
    
    async def record_login_failure(
        self,
        ip: str,
        username: str,
        password_hash: Optional[str] = None,
    ) -> dict:
        """
        Record a failed login attempt.
        
        This method should be called by the application on login failure.
        
        Args:
            ip: Client IP
            username: Attempted username
            password_hash: Hash of attempted password (for credential stuffing detection)
            
        Returns:
            Detection result if credential stuffing detected
        """
        if not self.redis:
            return {"detected": False}
        
        try:
            now = time.time()
            
            # Record login attempt
            login_key = f"{self.PREFIX_LOGIN_ATTEMPTS}{ip}"
            await self.redis.zadd(login_key, {f"{now}:{username}": now})
            await self.redis.expire(login_key, self.BRUTE_FORCE_WINDOW * 2)
            
            # Check for credential stuffing if password hash provided
            if password_hash:
                pwd_key = f"{self.PREFIX_PASSWORD_HASH}{password_hash}"
                
                # Add username to set of users with this password
                await self.redis.sadd(pwd_key, username)
                await self.redis.expire(pwd_key, self.CREDENTIAL_STUFFING_WINDOW)
                
                # Count unique usernames with same password
                unique_users = await self.redis.scard(pwd_key)
                
                if unique_users >= self.CREDENTIAL_STUFFING_THRESHOLD:
                    logger.critical(f"Credential stuffing detected: {unique_users} users with same password")
                    return {
                        "detected": True,
                        "attack_type": AttackType.CREDENTIAL_STUFFING,
                        "owasp": OWASPCategory.A07_AUTH_FAILURES,
                        "severity": Severity.CRITICAL,
                        "flag": f"credential_stuffing:{unique_users}_users",
                        "details": {"unique_usernames": unique_users},
                    }
            
            return {"detected": False}
            
        except Exception as e:
            logger.error(f"Login failure recording error: {e}")
            return {"detected": False}
    
    async def _check_scraping(self, request: NormalisedRequest) -> dict:
        """
        Check for web scraping patterns.
        
        Detects sequential access to incrementing IDs with non-browser user agent.
        
        Args:
            request: Normalised request
            
        Returns:
            Detection result dict
        """
        if not self.redis or request.method != "GET":
            return {"detected": False}
        
        try:
            # Check for numeric ID in path
            id_match = re.search(r'/(\d+)(?:/|$|\?)', request.path)
            if not id_match:
                return {"detected": False}
            
            current_id = int(id_match.group(1))
            ip = request.client_ip
            key = f"{self.PREFIX_SEQUENTIAL_ACCESS}{ip}"
            
            # Get previous IDs
            prev_data = await self.redis.get(key)
            
            if prev_data:
                prev_ids = [int(x) for x in prev_data.split(",")]
                prev_ids.append(current_id)
                
                # Keep last 100 IDs
                if len(prev_ids) > 100:
                    prev_ids = prev_ids[-100:]
                
                # Check for sequential pattern
                sequential_count = 0
                for i in range(1, len(prev_ids)):
                    if prev_ids[i] == prev_ids[i-1] + 1:
                        sequential_count += 1
                
                # Store updated IDs
                await self.redis.set(key, ",".join(str(x) for x in prev_ids), ex=self.SCRAPING_WINDOW)
                
                # Check if scraping threshold reached
                if sequential_count >= self.SCRAPING_THRESHOLD:
                    # Additional check: non-browser user agent
                    is_browser = any(b in request.user_agent.lower() for b in ["mozilla", "chrome", "safari", "firefox", "edge", "opera"])
                    
                    if not is_browser:
                        logger.warning(f"Scraping detected: {ip} - {sequential_count} sequential IDs")
                        return {
                            "detected": True,
                            "attack_type": AttackType.SCRAPING,
                            "owasp": OWASPCategory.BOT_DETECTION,
                            "severity": Severity.MEDIUM,
                            "flag": f"scraping:{sequential_count}_sequential_ids",
                            "details": {"sequential_count": sequential_count},
                        }
            else:
                # First request, store ID
                await self.redis.set(key, str(current_id), ex=self.SCRAPING_WINDOW)
            
            return {"detected": False}
            
        except Exception as e:
            logger.error(f"Scraping check error: {e}")
            return {"detected": False}
    
    async def _check_session_fixation(self, request: NormalisedRequest) -> dict:
        """
        Check for session fixation attempts.
        
        Detects session IDs in URL parameters.
        
        Args:
            request: Normalised request
            
        Returns:
            Detection result dict
        """
        session_params = [
            "PHPSESSID", "JSESSIONID", "ASPSESSIONID",
            "sessionid", "session_id", "sid", "sess",
        ]
        
        query_lower = request.query_string.lower()
        
        for param in session_params:
            if param.lower() in query_lower:
                logger.warning(f"Session fixation attempt: {param} in URL")
                return {
                    "detected": True,
                    "attack_type": AttackType.SESSION_FIXATION,
                    "owasp": OWASPCategory.A07_AUTH_FAILURES,
                    "severity": Severity.MEDIUM,
                    "flag": f"session_fixation:{param}",
                    "details": {"parameter": param},
                }
        
        return {"detected": False}
    
    async def check_slowloris(
        self,
        ip: str,
        connection_id: str,
        headers_complete: bool,
        connection_duration: float,
    ) -> dict:
        """
        Check for Slowloris-style attacks.
        
        This should be called by the server for slow connections.
        
        Args:
            ip: Client IP
            connection_id: Unique connection identifier
            headers_complete: Whether HTTP headers were fully received
            connection_duration: How long the connection has been open
            
        Returns:
            Detection result dict
        """
        if not headers_complete and connection_duration > self.SLOWLORIS_THRESHOLD:
            logger.warning(f"Slowloris attack detected: {ip} - {connection_duration}s incomplete")
            return {
                "detected": True,
                "attack_type": AttackType.SLOWLORIS,
                "owasp": OWASPCategory.BOT_DETECTION,
                "severity": Severity.HIGH,
                "flag": f"slowloris:{connection_duration}s",
                "details": {
                    "connection_duration": connection_duration,
                    "headers_complete": headers_complete,
                },
            }
        
        return {"detected": False}
    
    async def get_ip_behavior_profile(self, ip: str) -> dict:
        """
        Get behavioral profile for an IP.
        
        Args:
            ip: IP address
            
        Returns:
            Dict with behavioral data
        """
        if not self.redis:
            return {}
        
        try:
            profile = {
                "ip": ip,
                "request_rate": 0,
                "login_attempts": 0,
                "sequential_access_count": 0,
            }
            
            # Get request count
            now = int(time.time())
            req_key = f"{self.PREFIX_REQUEST_COUNT}{ip}:{now // 60}"
            count = await self.redis.get(req_key)
            profile["request_rate"] = int(count) if count else 0
            
            # Get login attempts
            login_key = f"{self.PREFIX_LOGIN_ATTEMPTS}{ip}"
            profile["login_attempts"] = await self.redis.zcard(login_key)
            
            # Get sequential access
            seq_key = f"{self.PREFIX_SEQUENTIAL_ACCESS}{ip}"
            seq_data = await self.redis.get(seq_key)
            if seq_data:
                profile["sequential_access_count"] = len(seq_data.split(","))
            
            return profile
            
        except Exception as e:
            logger.error(f"Error getting behavior profile for {ip}: {e}")
            return {}
