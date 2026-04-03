#!/usr/bin/env python3
"""
SentinelAI - Threat Intelligence Sync Script

Syncs threat intelligence from external sources:
- AbuseIPDB top bad IPs
- Tor exit node list
- Known malicious IP lists

Run as a daily cron job: 0 1 * * * /path/to/sync_threat_intel.py
"""

import asyncio
import aiohttp
import logging
import os
import sys
from datetime import datetime, timezone

# Add parent directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'backend'))

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('sentinelai.threat_intel')


TOR_EXIT_LIST_URL = "https://check.torproject.org/torbulkexitlist"
ABUSEIPDB_BLACKLIST_URL = "https://api.abuseipdb.com/api/v2/blacklist"


async def fetch_tor_exit_nodes() -> list[str]:
    """Fetch list of Tor exit nodes."""
    logger.info("Fetching Tor exit node list...")
    
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(TOR_EXIT_LIST_URL, timeout=30) as response:
                if response.status == 200:
                    text = await response.text()
                    ips = [line.strip() for line in text.split('\n') if line.strip() and not line.startswith('#')]
                    logger.info(f"Fetched {len(ips)} Tor exit nodes")
                    return ips
                else:
                    logger.error(f"Failed to fetch Tor list: HTTP {response.status}")
                    return []
    except Exception as e:
        logger.error(f"Error fetching Tor exit nodes: {e}")
        return []


async def fetch_abuseipdb_blacklist(api_key: str, limit: int = 1000) -> list[dict]:
    """Fetch AbuseIPDB blacklist."""
    if not api_key:
        logger.warning("AbuseIPDB API key not configured, skipping")
        return []
    
    logger.info("Fetching AbuseIPDB blacklist...")
    
    try:
        headers = {
            "Key": api_key,
            "Accept": "application/json",
        }
        params = {
            "confidenceMinimum": 90,
            "limit": limit,
        }
        
        async with aiohttp.ClientSession() as session:
            async with session.get(
                ABUSEIPDB_BLACKLIST_URL,
                headers=headers,
                params=params,
                timeout=30
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    ips = data.get("data", [])
                    logger.info(f"Fetched {len(ips)} IPs from AbuseIPDB")
                    return ips
                else:
                    logger.error(f"Failed to fetch AbuseIPDB: HTTP {response.status}")
                    return []
    except Exception as e:
        logger.error(f"Error fetching AbuseIPDB blacklist: {e}")
        return []


async def update_redis_blocklist(ips: list[str], source: str, ttl: int = 86400):
    """Update Redis blocklist with fetched IPs."""
    try:
        import redis.asyncio as aioredis
        from config import get_settings
        
        settings = get_settings()
        redis_client = aioredis.from_url(settings.redis_url)
        
        pipe = redis_client.pipeline()
        
        for ip in ips:
            key = f"sentinelai:blocked:{ip}"
            pipe.hset(key, mapping={
                "reason": f"Threat Intel - {source}",
                "blocked_at": datetime.now(timezone.utc).isoformat(),
                "source": source,
            })
            pipe.expire(key, ttl)
        
        await pipe.execute()
        await redis_client.close()
        
        logger.info(f"Added {len(ips)} IPs to Redis blocklist from {source}")
        
    except Exception as e:
        logger.error(f"Failed to update Redis blocklist: {e}")


async def update_database(ips: list[dict], source: str):
    """Update database with threat intelligence."""
    try:
        from database import get_db_session
        from models import ThreatIntelCache
        from sqlalchemy import delete

        async with get_db_session() as session:
            # Clear old entries from this source
            await session.execute(
                delete(ThreatIntelCache).where(ThreatIntelCache.source == source)
            )

            # Insert new entries
            for ip_data in ips[:1000]:  # Limit to 1000
                ip = ip_data if isinstance(ip_data, str) else ip_data.get("ipAddress")
                score = ip_data.get("abuseConfidenceScore", 100) if isinstance(ip_data, dict) else 100

                entry = ThreatIntelCache(
                    ip_address=ip,
                    source=source,
                    abuse_score=score,
                    fetched_at=datetime.now(timezone.utc),
                    expires_at=datetime.now(timezone.utc).replace(hour=0, minute=0, second=0),
                )
                session.add(entry)

            logger.info(f"Updated database with {len(ips[:1000])} entries from {source}")
            
    except Exception as e:
        logger.error(f"Failed to update database: {e}")


async def main():
    """Main sync workflow."""
    logger.info("Starting threat intelligence sync...")
    
    # Load settings
    try:
        from config import get_settings
        settings = get_settings()
        abuseipdb_key = settings.abuseipdb_api_key
    except:
        abuseipdb_key = os.environ.get("ABUSEIPDB_API_KEY")
    
    # Fetch Tor exit nodes
    tor_ips = await fetch_tor_exit_nodes()
    if tor_ips:
        await update_redis_blocklist(tor_ips, "tor_exit_nodes")
        await update_database([{"ipAddress": ip} for ip in tor_ips], "tor_exit_nodes")
    
    # Fetch AbuseIPDB blacklist
    abuse_ips = await fetch_abuseipdb_blacklist(abuseipdb_key)
    if abuse_ips:
        ip_list = [entry.get("ipAddress") for entry in abuse_ips]
        await update_redis_blocklist(ip_list, "abuseipdb")
        await update_database(abuse_ips, "abuseipdb")
    
    logger.info("Threat intelligence sync complete!")
    
    # Summary
    logger.info(f"Summary:")
    logger.info(f"  Tor exit nodes: {len(tor_ips)}")
    logger.info(f"  AbuseIPDB IPs: {len(abuse_ips)}")


if __name__ == "__main__":
    asyncio.run(main())
