"""
SentinelAI Threat Intelligence Module

AbuseIPDB integration, VirusTotal lookup, and Tor exit node management.

Module 16: Threat Intelligence Integration
"""

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx
import redis.asyncio as aioredis

from config import Settings

logger = logging.getLogger("sentinelai.threat_intel")


class ThreatIntelligence:
    """
    Threat intelligence integration.
    
    Features:
    - AbuseIPDB reputation checking
    - VirusTotal IP lookup
    - Tor exit node list management
    - Result caching
    - Auto-blocking of known bad IPs
    """
    
    ABUSEIPDB_API = "https://api.abuseipdb.com/api/v2"
    VIRUSTOTAL_API = "https://www.virustotal.com/api/v3"
    TOR_EXIT_LIST_URL = "https://check.torproject.org/torbulkexitlist"
    
    PREFIX_CACHE = "waf:threat_intel:"
    PREFIX_TOR = "waf:tor_exits"
    
    def __init__(
        self,
        redis_client: Optional[aioredis.Redis],
        settings: Settings
    ):
        """
        Initialize threat intelligence service.
        
        Args:
            redis_client: Redis client for caching
            settings: Application settings
        """
        self.redis = redis_client
        self.settings = settings
        self.cache_ttl = settings.threat_intel_cache_ttl
    
    async def check_ip(self, ip: str) -> dict:
        """
        Check IP reputation across all sources.
        
        Args:
            ip: IP address to check
            
        Returns:
            Dict with reputation data
        """
        # Check cache first
        cached = await self._get_cached(ip)
        if cached:
            return cached
        
        result = {
            "ip": ip,
            "is_malicious": False,
            "is_tor_exit": False,
            "abuseipdb_score": None,
            "categories": [],
            "should_block": False,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
        
        # Run checks in parallel
        tasks = []
        
        if self.settings.abuseipdb_api_key:
            tasks.append(("abuseipdb", self._check_abuseipdb(ip)))
        
        if self.settings.virustotal_api_key:
            tasks.append(("virustotal", self._check_virustotal(ip)))
        
        tasks.append(("tor", self._check_tor_exit(ip)))
        
        if tasks:
            responses = await asyncio.gather(
                *[t[1] for t in tasks],
                return_exceptions=True
            )
            
            for (source, _), response in zip(tasks, responses):
                if isinstance(response, Exception):
                    logger.error(f"Threat intel error ({source}): {response}")
                    continue
                
                if source == "abuseipdb" and response:
                    result["abuseipdb_score"] = response.get("score")
                    result["abuseipdb_reports"] = response.get("reports")
                    result["categories"].extend(response.get("categories", []))
                    
                    if response.get("score", 0) > 80:
                        result["is_malicious"] = True
                        result["should_block"] = True
                
                elif source == "virustotal" and response:
                    result["virustotal_malicious"] = response.get("malicious")
                    result["virustotal_suspicious"] = response.get("suspicious")
                    
                    if response.get("malicious", 0) > 3:
                        result["is_malicious"] = True
                        result["should_block"] = True
                
                elif source == "tor":
                    result["is_tor_exit"] = response
                    if response:
                        result["categories"].append("tor_exit_node")
        
        # Cache result
        await self._cache_result(ip, result)
        
        return result
    
    async def _check_abuseipdb(self, ip: str) -> Optional[dict]:
        """
        Check IP against AbuseIPDB.
        
        Args:
            ip: IP address
            
        Returns:
            Dict with AbuseIPDB data
        """
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.get(
                    f"{self.ABUSEIPDB_API}/check",
                    params={
                        "ipAddress": ip,
                        "maxAgeInDays": 90,
                        "verbose": True,
                    },
                    headers={
                        "Key": self.settings.abuseipdb_api_key,
                        "Accept": "application/json",
                    },
                )
                
                if response.status_code == 200:
                    data = response.json().get("data", {})
                    
                    # Map category IDs to names
                    category_names = self._map_abuseipdb_categories(
                        data.get("reports", [])
                    )
                    
                    return {
                        "score": data.get("abuseConfidenceScore", 0),
                        "reports": data.get("totalReports", 0),
                        "last_reported": data.get("lastReportedAt"),
                        "country": data.get("countryCode"),
                        "isp": data.get("isp"),
                        "domain": data.get("domain"),
                        "is_tor": data.get("isTor", False),
                        "categories": category_names,
                    }
                else:
                    logger.warning(f"AbuseIPDB API error: {response.status_code}")
                    
        except Exception as e:
            logger.error(f"AbuseIPDB check failed: {e}")
        
        return None
    
    def _map_abuseipdb_categories(self, reports: list) -> list[str]:
        """Map AbuseIPDB category IDs to names."""
        category_map = {
            3: "Fraud Orders",
            4: "DDoS Attack",
            5: "FTP Brute-Force",
            6: "Ping of Death",
            7: "Phishing",
            8: "Fraud VoIP",
            9: "Open Proxy",
            10: "Web Spam",
            11: "Email Spam",
            12: "Blog Spam",
            13: "VPN IP",
            14: "Port Scan",
            15: "Hacking",
            16: "SQL Injection",
            17: "Spoofing",
            18: "Brute-Force",
            19: "Bad Web Bot",
            20: "Exploited Host",
            21: "Web App Attack",
            22: "SSH",
            23: "IoT Targeted",
        }
        
        categories = set()
        for report in reports[:10]:  # Check first 10 reports
            for cat_id in report.get("categories", []):
                if cat_id in category_map:
                    categories.add(category_map[cat_id])
        
        return list(categories)
    
    async def _check_virustotal(self, ip: str) -> Optional[dict]:
        """
        Check IP against VirusTotal.
        
        Args:
            ip: IP address
            
        Returns:
            Dict with VirusTotal data
        """
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.get(
                    f"{self.VIRUSTOTAL_API}/ip_addresses/{ip}",
                    headers={
                        "x-apikey": self.settings.virustotal_api_key,
                    },
                )
                
                if response.status_code == 200:
                    data = response.json().get("data", {}).get("attributes", {})
                    stats = data.get("last_analysis_stats", {})
                    
                    return {
                        "malicious": stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "harmless": stats.get("harmless", 0),
                        "undetected": stats.get("undetected", 0),
                        "country": data.get("country"),
                        "asn": data.get("asn"),
                        "as_owner": data.get("as_owner"),
                    }
                else:
                    logger.warning(f"VirusTotal API error: {response.status_code}")
                    
        except Exception as e:
            logger.error(f"VirusTotal check failed: {e}")
        
        return None
    
    async def _check_tor_exit(self, ip: str) -> bool:
        """
        Check if IP is a Tor exit node.
        
        Args:
            ip: IP address
            
        Returns:
            True if Tor exit node
        """
        if not self.redis:
            return False
        
        try:
            return await self.redis.sismember(self.PREFIX_TOR, ip) > 0
        except Exception:
            return False
    
    async def update_tor_exit_list(self) -> int:
        """
        Update Tor exit node list from Tor project.
        
        Returns:
            Number of nodes loaded
        """
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(self.TOR_EXIT_LIST_URL)
                
                if response.status_code == 200:
                    nodes = {
                        line.strip()
                        for line in response.text.split("\n")
                        if line.strip() and not line.startswith("#")
                    }
                    
                    if self.redis and nodes:
                        # Clear old list and add new
                        await self.redis.delete(self.PREFIX_TOR)
                        await self.redis.sadd(self.PREFIX_TOR, *nodes)
                        await self.redis.expire(self.PREFIX_TOR, 86400)
                        
                        logger.info(f"Updated Tor exit list: {len(nodes)} nodes")
                    
                    return len(nodes)
                    
        except Exception as e:
            logger.error(f"Failed to update Tor list: {e}")
        
        return 0
    
    async def get_top_bad_ips(self, limit: int = 100) -> list[str]:
        """
        Get top malicious IPs from AbuseIPDB blacklist.
        
        Args:
            limit: Number of IPs to fetch
            
        Returns:
            List of IP addresses
        """
        if not self.settings.abuseipdb_api_key:
            return []
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(
                    f"{self.ABUSEIPDB_API}/blacklist",
                    params={
                        "confidenceMinimum": 90,
                        "limit": limit,
                    },
                    headers={
                        "Key": self.settings.abuseipdb_api_key,
                        "Accept": "application/json",
                    },
                )
                
                if response.status_code == 200:
                    data = response.json().get("data", [])
                    return [entry.get("ipAddress") for entry in data if entry.get("ipAddress")]
                    
        except Exception as e:
            logger.error(f"Failed to get AbuseIPDB blacklist: {e}")
        
        return []
    
    async def _get_cached(self, ip: str) -> Optional[dict]:
        """Get cached threat intel result."""
        if not self.redis:
            return None
        
        try:
            import json
            key = f"{self.PREFIX_CACHE}{ip}"
            data = await self.redis.get(key)
            if data:
                return json.loads(data)
        except Exception:
            pass
        
        return None
    
    async def _cache_result(self, ip: str, result: dict) -> None:
        """Cache threat intel result."""
        if not self.redis:
            return
        
        try:
            import json
            key = f"{self.PREFIX_CACHE}{ip}"
            await self.redis.set(key, json.dumps(result), ex=self.cache_ttl)
        except Exception as e:
            logger.error(f"Failed to cache threat intel: {e}")
    
    async def get_stats(self) -> dict:
        """Get threat intelligence statistics."""
        if not self.redis:
            return {}
        
        try:
            tor_count = await self.redis.scard(self.PREFIX_TOR)
            
            return {
                "tor_exit_nodes": tor_count,
                "cache_ttl": self.cache_ttl,
                "abuseipdb_enabled": bool(self.settings.abuseipdb_api_key),
                "virustotal_enabled": bool(self.settings.virustotal_api_key),
            }
        except Exception:
            return {}
