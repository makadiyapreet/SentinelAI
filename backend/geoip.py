"""
SentinelAI GeoIP Module

IP geolocation using ip-api.com or MaxMind GeoLite2.
Includes Tor/proxy/VPN detection.

Module 13: GeoIP Tracking
"""

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx
import redis.asyncio as aioredis

from config import Settings
from schemas import GeoIPInfo

logger = logging.getLogger("sentinelai.geoip")


class GeoIPService:
    """
    GeoIP lookup service with caching.
    
    Supports:
    - ip-api.com (free tier, rate limited)
    - MaxMind GeoLite2 (offline, requires DB file)
    - Tor exit node detection
    - Proxy/VPN detection
    """
    
    # ip-api.com endpoint
    IP_API_URL = "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,lat,lon,timezone,isp,org,as,proxy,hosting,query"
    
    # Cache TTL
    CACHE_TTL = 86400  # 24 hours
    
    # Known Tor exit nodes (subset - full list should be fetched daily)
    TOR_EXIT_NODES: set[str] = set()
    
    def __init__(
        self,
        redis_client: Optional[aioredis.Redis],
        settings: Settings
    ):
        """
        Initialize GeoIP service.
        
        Args:
            redis_client: Redis client for caching
            settings: Application settings
        """
        self.redis = redis_client
        self.settings = settings
        self.provider = settings.geoip_provider
        self.maxmind_reader = None
        
        # Load MaxMind if configured
        if self.provider == "maxmind" and settings.maxmind_db_path:
            self._load_maxmind(settings.maxmind_db_path)
    
    def _load_maxmind(self, db_path: str) -> None:
        """Load MaxMind GeoLite2 database."""
        try:
            import geoip2.database
            self.maxmind_reader = geoip2.database.Reader(db_path)
            logger.info(f"Loaded MaxMind database from {db_path}")
        except ImportError:
            logger.warning("geoip2 package not installed - falling back to ip-api")
            self.provider = "ip-api"
        except Exception as e:
            logger.error(f"Failed to load MaxMind database: {e}")
            self.provider = "ip-api"
    
    async def lookup(self, ip: str) -> GeoIPInfo:
        """
        Look up GeoIP information for an IP address.
        
        Args:
            ip: IP address to look up
            
        Returns:
            GeoIPInfo with location and classification data
        """
        # Check cache first
        cached = await self._get_cached(ip)
        if cached:
            return cached
        
        # Perform lookup based on provider
        if self.provider == "maxmind" and self.maxmind_reader:
            result = await self._lookup_maxmind(ip)
        else:
            result = await self._lookup_ip_api(ip)
        
        # Check Tor exit node status
        result.is_tor = ip in self.TOR_EXIT_NODES
        
        # Cache result
        await self._cache_result(ip, result)
        
        return result
    
    async def _lookup_ip_api(self, ip: str) -> GeoIPInfo:
        """
        Look up IP using ip-api.com.
        
        Args:
            ip: IP address
            
        Returns:
            GeoIPInfo
        """
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.get(self.IP_API_URL.format(ip=ip))
                
                if response.status_code != 200:
                    logger.warning(f"ip-api returned {response.status_code} for {ip}")
                    return GeoIPInfo(ip=ip)
                
                data = response.json()
                
                if data.get("status") == "fail":
                    logger.warning(f"ip-api failed for {ip}: {data.get('message')}")
                    return GeoIPInfo(ip=ip)
                
                return GeoIPInfo(
                    ip=ip,
                    country_code=data.get("countryCode"),
                    country_name=data.get("country"),
                    region=data.get("regionName"),
                    city=data.get("city"),
                    latitude=data.get("lat"),
                    longitude=data.get("lon"),
                    timezone=data.get("timezone"),
                    isp=data.get("isp"),
                    org=data.get("org"),
                    asn=data.get("as", "").split()[0] if data.get("as") else None,
                    is_proxy=data.get("proxy", False),
                    is_datacenter=data.get("hosting", False),
                )
                
        except httpx.TimeoutException:
            logger.warning(f"ip-api timeout for {ip}")
            return GeoIPInfo(ip=ip)
        except Exception as e:
            logger.error(f"ip-api error for {ip}: {e}")
            return GeoIPInfo(ip=ip)
    
    async def _lookup_maxmind(self, ip: str) -> GeoIPInfo:
        """
        Look up IP using MaxMind GeoLite2.
        
        Args:
            ip: IP address
            
        Returns:
            GeoIPInfo
        """
        try:
            # Run in thread pool since geoip2 is synchronous
            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(
                None,
                self.maxmind_reader.city,
                ip
            )
            
            return GeoIPInfo(
                ip=ip,
                country_code=response.country.iso_code,
                country_name=response.country.name,
                region=response.subdivisions.most_specific.name if response.subdivisions else None,
                city=response.city.name,
                latitude=response.location.latitude,
                longitude=response.location.longitude,
                timezone=response.location.time_zone,
            )
            
        except Exception as e:
            logger.error(f"MaxMind lookup error for {ip}: {e}")
            return GeoIPInfo(ip=ip)
    
    async def _get_cached(self, ip: str) -> Optional[GeoIPInfo]:
        """
        Get cached GeoIP result.
        
        Args:
            ip: IP address
            
        Returns:
            Cached GeoIPInfo or None
        """
        if not self.redis:
            return None
        
        try:
            key = f"geoip:{ip}"
            data = await self.redis.hgetall(key)
            
            if data:
                return GeoIPInfo(
                    ip=ip,
                    country_code=data.get("country_code"),
                    country_name=data.get("country_name"),
                    region=data.get("region"),
                    city=data.get("city"),
                    latitude=float(data["latitude"]) if data.get("latitude") else None,
                    longitude=float(data["longitude"]) if data.get("longitude") else None,
                    timezone=data.get("timezone"),
                    isp=data.get("isp"),
                    org=data.get("org"),
                    asn=data.get("asn"),
                    is_proxy=data.get("is_proxy") == "true",
                    is_vpn=data.get("is_vpn") == "true",
                    is_tor=data.get("is_tor") == "true",
                    is_datacenter=data.get("is_datacenter") == "true",
                    threat_score=int(data["threat_score"]) if data.get("threat_score") else None,
                )
            
            return None
            
        except Exception as e:
            logger.error(f"Cache get error for {ip}: {e}")
            return None
    
    async def _cache_result(self, ip: str, info: GeoIPInfo) -> None:
        """
        Cache GeoIP result.
        
        Args:
            ip: IP address
            info: GeoIP information
        """
        if not self.redis:
            return
        
        try:
            key = f"geoip:{ip}"
            data = {
                "country_code": info.country_code or "",
                "country_name": info.country_name or "",
                "region": info.region or "",
                "city": info.city or "",
                "latitude": str(info.latitude) if info.latitude else "",
                "longitude": str(info.longitude) if info.longitude else "",
                "timezone": info.timezone or "",
                "isp": info.isp or "",
                "org": info.org or "",
                "asn": info.asn or "",
                "is_proxy": "true" if info.is_proxy else "false",
                "is_vpn": "true" if info.is_vpn else "false",
                "is_tor": "true" if info.is_tor else "false",
                "is_datacenter": "true" if info.is_datacenter else "false",
                "threat_score": str(info.threat_score) if info.threat_score else "",
            }
            
            await self.redis.hset(key, mapping=data)
            await self.redis.expire(key, self.CACHE_TTL)
            
        except Exception as e:
            logger.error(f"Cache set error for {ip}: {e}")
    
    async def update_tor_exit_nodes(self) -> int:
        """
        Update the list of Tor exit nodes.
        
        Fetches from Tor project's exit list.
        
        Returns:
            Number of exit nodes loaded
        """
        try:
            url = "https://check.torproject.org/torbulkexitlist"
            
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(url)
                
                if response.status_code == 200:
                    nodes = set(
                        line.strip()
                        for line in response.text.split("\n")
                        if line.strip() and not line.startswith("#")
                    )
                    
                    self.TOR_EXIT_NODES = nodes
                    
                    # Also cache in Redis for other instances
                    if self.redis:
                        await self.redis.delete("tor_exit_nodes")
                        if nodes:
                            await self.redis.sadd("tor_exit_nodes", *nodes)
                            await self.redis.expire("tor_exit_nodes", 86400)
                    
                    logger.info(f"Updated Tor exit node list: {len(nodes)} nodes")
                    return len(nodes)
            
            return 0
            
        except Exception as e:
            logger.error(f"Failed to update Tor exit nodes: {e}")
            return 0
    
    async def load_tor_exit_nodes_from_cache(self) -> None:
        """Load Tor exit nodes from Redis cache."""
        if not self.redis:
            return
        
        try:
            nodes = await self.redis.smembers("tor_exit_nodes")
            if nodes:
                self.TOR_EXIT_NODES = set(nodes)
                logger.info(f"Loaded {len(nodes)} Tor exit nodes from cache")
        except Exception as e:
            logger.error(f"Failed to load Tor nodes from cache: {e}")
    
    async def is_tor_exit(self, ip: str) -> bool:
        """
        Check if IP is a Tor exit node.
        
        Args:
            ip: IP address
            
        Returns:
            True if Tor exit node
        """
        if ip in self.TOR_EXIT_NODES:
            return True
        
        # Also check Redis if available
        if self.redis:
            try:
                return await self.redis.sismember("tor_exit_nodes", ip) > 0
            except Exception:
                pass
        
        return False
    
    async def get_batch(self, ips: list[str]) -> dict[str, GeoIPInfo]:
        """
        Look up multiple IPs (with rate limiting).
        
        Args:
            ips: List of IP addresses
            
        Returns:
            Dict mapping IP to GeoIPInfo
        """
        results = {}
        
        # Process in batches to respect rate limits
        batch_size = 15  # ip-api allows 15 req/sec on free tier
        
        for i in range(0, len(ips), batch_size):
            batch = ips[i:i + batch_size]
            
            # Look up batch concurrently
            tasks = [self.lookup(ip) for ip in batch]
            batch_results = await asyncio.gather(*tasks, return_exceptions=True)
            
            for ip, result in zip(batch, batch_results):
                if isinstance(result, GeoIPInfo):
                    results[ip] = result
                else:
                    results[ip] = GeoIPInfo(ip=ip)
            
            # Rate limit delay between batches
            if i + batch_size < len(ips):
                await asyncio.sleep(1.0)
        
        return results
