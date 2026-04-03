"""
SentinelAI IP Blocking Module

Redis-backed IP blocking with three-strike system, whitelist,
country-level blocking, and ASN blocking.

Module 4: Auto IP Blocking
"""

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Optional

import redis.asyncio as aioredis

from config import Settings
from schemas import BlockType, Severity

logger = logging.getLogger("sentinelai.blocker")


class IPBlocker:
    """
    Redis-backed IP blocking system.
    
    Features:
    - Three-strike system with escalating blocks
    - Configurable TTL: temporary, medium, long, permanent
    - Whitelist bypass
    - Country-level blocking
    - ASN-level blocking
    - Export as iptables/nginx rules
    """
    
    # Redis key prefixes
    PREFIX_BLOCKED = "waf:blocked:"
    PREFIX_WHITELIST = "waf:whitelist:"
    PREFIX_STRIKES = "waf:strikes:"
    PREFIX_STRIKE_LOG = "waf:strike_log:"
    PREFIX_COUNTRY_BLOCK = "waf:country_block"
    PREFIX_ASN_BLOCK = "waf:asn_block"
    
    def __init__(self, redis_client: Optional[aioredis.Redis], settings: Settings):
        """
        Initialize IP blocker.
        
        Args:
            redis_client: Redis client instance
            settings: Application settings
        """
        self.redis = redis_client
        self.settings = settings
        
        # Block durations in seconds
        self.durations = {
            BlockType.TEMPORARY: settings.temp_block_duration,
            BlockType.MEDIUM: settings.medium_block_duration,
            BlockType.LONG: settings.long_block_duration,
            BlockType.PERMANENT: 0,  # No expiry
        }
    
    async def is_blocked(self, ip: str) -> tuple[bool, str]:
        """
        Check if an IP is blocked.
        
        Args:
            ip: IP address to check
            
        Returns:
            Tuple of (is_blocked, reason)
        """
        if not self.redis:
            return False, ""
        
        try:
            # Check direct IP block
            key = f"{self.PREFIX_BLOCKED}{ip}"
            block_data = await self.redis.hgetall(key)
            
            if block_data:
                reason = block_data.get("reason", "Blocked by WAF")
                return True, reason
            
            return False, ""
            
        except Exception as e:
            logger.error(f"Error checking block status for {ip}: {e}")
            return False, ""
    
    async def is_whitelisted(self, ip: str) -> bool:
        """
        Check if an IP is whitelisted.
        
        Args:
            ip: IP address to check
            
        Returns:
            True if whitelisted
        """
        if not self.redis:
            return False
        
        try:
            key = f"{self.PREFIX_WHITELIST}{ip}"
            return await self.redis.exists(key) > 0
        except Exception as e:
            logger.error(f"Error checking whitelist for {ip}: {e}")
            return False
    
    async def is_country_blocked(self, country_code: str) -> bool:
        """
        Check if a country is blocked.
        
        Args:
            country_code: ISO country code (e.g., 'RU', 'CN')
            
        Returns:
            True if country is blocked
        """
        if not self.redis or not country_code:
            return False
        
        try:
            return await self.redis.sismember(self.PREFIX_COUNTRY_BLOCK, country_code.upper()) > 0
        except Exception as e:
            logger.error(f"Error checking country block for {country_code}: {e}")
            return False
    
    async def is_asn_blocked(self, asn: str) -> bool:
        """
        Check if an ASN is blocked.
        
        Args:
            asn: Autonomous System Number
            
        Returns:
            True if ASN is blocked
        """
        if not self.redis or not asn:
            return False
        
        try:
            return await self.redis.sismember(self.PREFIX_ASN_BLOCK, asn) > 0
        except Exception as e:
            logger.error(f"Error checking ASN block for {asn}: {e}")
            return False
    
    async def record_strike(
        self,
        ip: str,
        severity: Severity,
        attack_type: str,
        country_code: Optional[str] = None,
        asn: Optional[str] = None,
    ) -> Optional[BlockType]:
        """
        Record a strike against an IP and potentially block it.
        
        Three-strike system:
        - 1 strike: Log only
        - 3 strikes in window: Temporary block (1 hr)
        - 10 total strikes: Permanent block
        
        Args:
            ip: IP address
            severity: Attack severity
            attack_type: Type of attack detected
            country_code: Optional country code
            asn: Optional ASN
            
        Returns:
            BlockType if IP was blocked, None otherwise
        """
        if not self.redis:
            return None
        
        try:
            strike_key = f"{self.PREFIX_STRIKES}{ip}"
            log_key = f"{self.PREFIX_STRIKE_LOG}{ip}"
            now = datetime.now(timezone.utc)
            
            # Add strike to sorted set with timestamp as score
            await self.redis.zadd(strike_key, {f"{now.timestamp()}:{attack_type}": now.timestamp()})
            
            # Set expiry on strike key (longer than window to allow counting)
            await self.redis.expire(strike_key, self.settings.strike_window * 2)
            
            # Log the strike
            strike_entry = {
                "timestamp": now.isoformat(),
                "attack_type": attack_type,
                "severity": severity.value,
            }
            await self.redis.lpush(log_key, str(strike_entry))
            await self.redis.ltrim(log_key, 0, 99)  # Keep last 100 strikes
            await self.redis.expire(log_key, 86400 * 7)  # 7 days
            
            # Count strikes in window
            window_start = now.timestamp() - self.settings.strike_window
            strikes_in_window = await self.redis.zcount(strike_key, window_start, "+inf")
            
            # Count total strikes
            total_strikes = await self.redis.zcard(strike_key)
            
            # Determine if we should block
            block_type = None
            
            # CRITICAL severity = immediate temp block
            if severity == Severity.CRITICAL:
                block_type = BlockType.TEMPORARY
            # 10+ total strikes = permanent
            elif total_strikes >= self.settings.strike_threshold_permanent:
                block_type = BlockType.PERMANENT
            # 3+ strikes in window = temporary
            elif strikes_in_window >= self.settings.strike_threshold_temp:
                block_type = BlockType.TEMPORARY
            
            if block_type:
                await self.block_ip(
                    ip=ip,
                    block_type=block_type,
                    reason=f"Auto-blocked: {attack_type} ({strikes_in_window} strikes in window, {total_strikes} total)",
                    attack_type=attack_type,
                    country_code=country_code,
                    asn=asn,
                )
                
                logger.warning(
                    f"IP BLOCKED | {ip} | Type: {block_type.value} | "
                    f"Strikes: {strikes_in_window} (window) / {total_strikes} (total) | "
                    f"Attack: {attack_type}"
                )
            
            return block_type
            
        except Exception as e:
            logger.error(f"Error recording strike for {ip}: {e}")
            return None
    
    async def block_ip(
        self,
        ip: str,
        block_type: BlockType,
        reason: str,
        attack_type: Optional[str] = None,
        country_code: Optional[str] = None,
        asn: Optional[str] = None,
        blocked_by: str = "auto",
    ) -> bool:
        """
        Block an IP address.
        
        Args:
            ip: IP address to block
            block_type: Type of block (determines duration)
            reason: Reason for blocking
            attack_type: Type of attack that triggered block
            country_code: Country code of IP
            asn: ASN of IP
            blocked_by: Who/what triggered the block
            
        Returns:
            True if successfully blocked
        """
        if not self.redis:
            return False
        
        try:
            key = f"{self.PREFIX_BLOCKED}{ip}"
            now = datetime.now(timezone.utc)
            
            block_data = {
                "ip": ip,
                "block_type": block_type.value,
                "reason": reason,
                "attack_type": attack_type or "",
                "country_code": country_code or "",
                "asn": asn or "",
                "blocked_by": blocked_by,
                "blocked_at": now.isoformat(),
            }
            
            # Store block data
            await self.redis.hset(key, mapping=block_data)
            
            # Set TTL if not permanent
            ttl = self.durations.get(block_type, 0)
            if ttl > 0:
                await self.redis.expire(key, ttl)
                block_data["expires_at"] = (now + timedelta(seconds=ttl)).isoformat()
            
            # Add to blocked IP set for listing
            await self.redis.sadd("waf:blocked_ips", ip)
            
            logger.info(f"Blocked IP {ip} | Type: {block_type.value} | Reason: {reason}")
            return True
            
        except Exception as e:
            logger.error(f"Error blocking IP {ip}: {e}")
            return False
    
    async def unblock_ip(self, ip: str, unblocked_by: str = "admin") -> bool:
        """
        Unblock an IP address.
        
        Args:
            ip: IP address to unblock
            unblocked_by: Who triggered the unblock
            
        Returns:
            True if successfully unblocked
        """
        if not self.redis:
            return False
        
        try:
            key = f"{self.PREFIX_BLOCKED}{ip}"
            
            # Delete block data
            deleted = await self.redis.delete(key)
            
            # Remove from blocked set
            await self.redis.srem("waf:blocked_ips", ip)
            
            # Clear strikes
            await self.redis.delete(f"{self.PREFIX_STRIKES}{ip}")
            
            if deleted:
                logger.info(f"Unblocked IP {ip} by {unblocked_by}")
                return True
            
            return False
            
        except Exception as e:
            logger.error(f"Error unblocking IP {ip}: {e}")
            return False
    
    async def whitelist_ip(
        self,
        ip: str,
        reason: str = "",
        added_by: str = "admin",
    ) -> bool:
        """
        Add an IP to the whitelist.
        
        Whitelisted IPs bypass all WAF checks.
        
        Args:
            ip: IP address to whitelist
            reason: Reason for whitelisting
            added_by: Who added the whitelist entry
            
        Returns:
            True if successfully whitelisted
        """
        if not self.redis:
            return False
        
        try:
            key = f"{self.PREFIX_WHITELIST}{ip}"
            now = datetime.now(timezone.utc)
            
            whitelist_data = {
                "ip": ip,
                "reason": reason,
                "added_by": added_by,
                "added_at": now.isoformat(),
            }
            
            await self.redis.hset(key, mapping=whitelist_data)
            await self.redis.sadd("waf:whitelist_ips", ip)
            
            # Also unblock if currently blocked
            await self.unblock_ip(ip, "whitelist")
            
            logger.info(f"Whitelisted IP {ip} | Reason: {reason}")
            return True
            
        except Exception as e:
            logger.error(f"Error whitelisting IP {ip}: {e}")
            return False
    
    async def remove_from_whitelist(self, ip: str) -> bool:
        """
        Remove an IP from the whitelist.
        
        Args:
            ip: IP address to remove
            
        Returns:
            True if successfully removed
        """
        if not self.redis:
            return False
        
        try:
            key = f"{self.PREFIX_WHITELIST}{ip}"
            deleted = await self.redis.delete(key)
            await self.redis.srem("waf:whitelist_ips", ip)
            
            if deleted:
                logger.info(f"Removed IP {ip} from whitelist")
                return True
            return False
            
        except Exception as e:
            logger.error(f"Error removing {ip} from whitelist: {e}")
            return False
    
    async def block_country(self, country_code: str, blocked_by: str = "admin") -> bool:
        """
        Block all traffic from a country.
        
        Args:
            country_code: ISO country code
            blocked_by: Who added the block
            
        Returns:
            True if successfully blocked
        """
        if not self.redis:
            return False
        
        try:
            await self.redis.sadd(self.PREFIX_COUNTRY_BLOCK, country_code.upper())
            logger.info(f"Blocked country {country_code} by {blocked_by}")
            return True
        except Exception as e:
            logger.error(f"Error blocking country {country_code}: {e}")
            return False
    
    async def unblock_country(self, country_code: str) -> bool:
        """
        Unblock a country.
        
        Args:
            country_code: ISO country code
            
        Returns:
            True if successfully unblocked
        """
        if not self.redis:
            return False
        
        try:
            await self.redis.srem(self.PREFIX_COUNTRY_BLOCK, country_code.upper())
            logger.info(f"Unblocked country {country_code}")
            return True
        except Exception as e:
            logger.error(f"Error unblocking country {country_code}: {e}")
            return False
    
    async def block_asn(self, asn: str, blocked_by: str = "admin") -> bool:
        """
        Block all traffic from an ASN.
        
        Args:
            asn: Autonomous System Number
            blocked_by: Who added the block
            
        Returns:
            True if successfully blocked
        """
        if not self.redis:
            return False
        
        try:
            await self.redis.sadd(self.PREFIX_ASN_BLOCK, asn)
            logger.info(f"Blocked ASN {asn} by {blocked_by}")
            return True
        except Exception as e:
            logger.error(f"Error blocking ASN {asn}: {e}")
            return False
    
    async def get_blocked_ips(self, limit: int = 100) -> list[dict]:
        """
        Get list of currently blocked IPs.
        
        Args:
            limit: Maximum number to return
            
        Returns:
            List of block records
        """
        if not self.redis:
            return []
        
        try:
            blocked_ips = await self.redis.smembers("waf:blocked_ips")
            results = []
            
            for ip in list(blocked_ips)[:limit]:
                key = f"{self.PREFIX_BLOCKED}{ip}"
                data = await self.redis.hgetall(key)
                if data:
                    # Add TTL info
                    ttl = await self.redis.ttl(key)
                    data["ttl_seconds"] = ttl if ttl > 0 else None
                    results.append(data)
            
            return results
            
        except Exception as e:
            logger.error(f"Error getting blocked IPs: {e}")
            return []
    
    async def get_whitelisted_ips(self) -> list[dict]:
        """
        Get list of whitelisted IPs.
        
        Returns:
            List of whitelist records
        """
        if not self.redis:
            return []
        
        try:
            whitelist_ips = await self.redis.smembers("waf:whitelist_ips")
            results = []
            
            for ip in whitelist_ips:
                key = f"{self.PREFIX_WHITELIST}{ip}"
                data = await self.redis.hgetall(key)
                if data:
                    results.append(data)
            
            return results
            
        except Exception as e:
            logger.error(f"Error getting whitelisted IPs: {e}")
            return []
    
    async def get_blocked_countries(self) -> list[str]:
        """
        Get list of blocked countries.
        
        Returns:
            List of country codes
        """
        if not self.redis:
            return []
        
        try:
            return list(await self.redis.smembers(self.PREFIX_COUNTRY_BLOCK))
        except Exception as e:
            logger.error(f"Error getting blocked countries: {e}")
            return []
    
    async def get_strike_history(self, ip: str) -> list[dict]:
        """
        Get strike history for an IP.
        
        Args:
            ip: IP address
            
        Returns:
            List of strike records
        """
        if not self.redis:
            return []
        
        try:
            log_key = f"{self.PREFIX_STRIKE_LOG}{ip}"
            entries = await self.redis.lrange(log_key, 0, 99)
            
            results = []
            for entry in entries:
                try:
                    # Parse the string dict back to dict
                    results.append(eval(entry))  # Safe since we control the data
                except Exception:
                    pass
            
            return results
            
        except Exception as e:
            logger.error(f"Error getting strike history for {ip}: {e}")
            return []
    
    async def export_iptables(self) -> str:
        """
        Export blocklist as iptables rules.
        
        Returns:
            iptables rules as string
        """
        blocked = await self.get_blocked_ips(limit=10000)
        
        rules = ["# SentinelAI WAF - iptables export"]
        rules.append(f"# Generated: {datetime.now(timezone.utc).isoformat()}")
        rules.append("")
        
        for block in blocked:
            ip = block.get("ip", "")
            reason = block.get("reason", "").replace('"', '\\"')
            if ip:
                rules.append(f'iptables -A INPUT -s {ip} -j DROP -m comment --comment "{reason}"')
        
        return "\n".join(rules)
    
    async def export_nginx(self) -> str:
        """
        Export blocklist as nginx deny directives.
        
        Returns:
            nginx config as string
        """
        blocked = await self.get_blocked_ips(limit=10000)
        
        rules = ["# SentinelAI WAF - nginx export"]
        rules.append(f"# Generated: {datetime.now(timezone.utc).isoformat()}")
        rules.append("")
        
        for block in blocked:
            ip = block.get("ip", "")
            if ip:
                rules.append(f"deny {ip};")
        
        return "\n".join(rules)
    
    async def get_stats(self) -> dict:
        """
        Get blocking statistics.
        
        Returns:
            Dict with statistics
        """
        if not self.redis:
            return {}
        
        try:
            blocked_count = await self.redis.scard("waf:blocked_ips")
            whitelist_count = await self.redis.scard("waf:whitelist_ips")
            country_count = await self.redis.scard(self.PREFIX_COUNTRY_BLOCK)
            asn_count = await self.redis.scard(self.PREFIX_ASN_BLOCK)
            
            return {
                "blocked_ips": blocked_count,
                "whitelisted_ips": whitelist_count,
                "blocked_countries": country_count,
                "blocked_asns": asn_count,
            }
            
        except Exception as e:
            logger.error(f"Error getting stats: {e}")
            return {}
