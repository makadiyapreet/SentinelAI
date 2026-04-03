"""
SentinelAI Forensic Logger Module

PostgreSQL-based forensic logging with SHA-256 chain integrity,
GDPR compliance features, and export capabilities.

Module 9: Forensics Logging
"""

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from config import Settings
from database import get_db_session
from models import AttackLog
from schemas import AttackLogEntry, Severity

logger = logging.getLogger("sentinelai.forensic_logger")


class ForensicLogger:
    """
    Forensic logging with tamper-evident SHA-256 chain.
    
    Features:
    - SHA-256 hash chaining for integrity (PCI DSS)
    - GDPR-compliant anonymization
    - CEF export format
    - Retention policy enforcement
    """
    
    def __init__(self, settings: Settings):
        """
        Initialize forensic logger.
        
        Args:
            settings: Application settings
        """
        self.settings = settings
        self._previous_hash: Optional[str] = None
    
    async def log(self, entry: AttackLogEntry) -> Optional[UUID]:
        """
        Log an attack event to the database.
        
        Args:
            entry: Attack log entry data
            
        Returns:
            UUID of created log entry, or None on failure
        """
        try:
            async with get_db_session() as session:
                # Get previous hash for chain
                previous_hash = await self._get_previous_hash(session)
                
                # Calculate hash for this entry
                log_hash = self._calculate_hash(entry, previous_hash)
                
                # Create log record
                log_record = AttackLog(
                    request_id=entry.request_id,
                    timestamp=entry.timestamp or datetime.now(timezone.utc),
                    ip_address=entry.ip_address,
                    country=entry.country,
                    city=entry.city,
                    latitude=entry.latitude,
                    longitude=entry.longitude,
                    asn=entry.asn,
                    isp=entry.isp,
                    is_tor=entry.is_tor,
                    is_proxy=entry.is_proxy,
                    is_datacenter=entry.is_datacenter,
                    attack_type=entry.attack_type,
                    owasp_category=entry.owasp_category,
                    severity=entry.severity.value,
                    raw_payload=entry.raw_payload[:10240] if entry.raw_payload else None,
                    user_agent=entry.user_agent,
                    endpoint=entry.endpoint,
                    http_method=entry.http_method,
                    blocked=entry.blocked,
                    action_taken=entry.action_taken.value,
                    ml_score=entry.ml_score,
                    rule_matched=entry.rule_matched,
                    response_code=entry.response_code,
                    session_id=entry.session_id,
                    log_hash=log_hash,
                    previous_hash=previous_hash,
                )
                
                session.add(log_record)
                await session.commit()
                
                self._previous_hash = log_hash
                
                logger.debug(f"Logged attack: {entry.attack_type} from {entry.ip_address}")
                return log_record.id
                
        except Exception as e:
            logger.error(f"Failed to log attack: {e}")
            return None
    
    async def _get_previous_hash(self, session: AsyncSession) -> Optional[str]:
        """
        Get the hash of the most recent log entry.
        
        Args:
            session: Database session
            
        Returns:
            Previous log hash or None
        """
        if self._previous_hash:
            return self._previous_hash
        
        try:
            result = await session.execute(
                select(AttackLog.log_hash)
                .order_by(AttackLog.timestamp.desc())
                .limit(1)
            )
            row = result.scalar_one_or_none()
            return row
        except Exception:
            return None
    
    def _calculate_hash(
        self,
        entry: AttackLogEntry,
        previous_hash: Optional[str]
    ) -> str:
        """
        Calculate SHA-256 hash for log entry.
        
        Hash includes: timestamp, IP, attack type, payload, previous hash
        
        Args:
            entry: Log entry
            previous_hash: Hash of previous entry
            
        Returns:
            SHA-256 hash string
        """
        data = {
            "timestamp": entry.timestamp.isoformat() if entry.timestamp else "",
            "ip_address": entry.ip_address,
            "attack_type": entry.attack_type,
            "endpoint": entry.endpoint,
            "payload_hash": hashlib.sha256(
                (entry.raw_payload or "").encode()
            ).hexdigest()[:16],
            "previous_hash": previous_hash or "",
        }
        
        content = json.dumps(data, sort_keys=True)
        return hashlib.sha256(content.encode()).hexdigest()
    
    async def verify_chain_integrity(
        self,
        start_id: Optional[UUID] = None,
        limit: int = 1000
    ) -> dict:
        """
        Verify SHA-256 chain integrity of log entries.
        
        Args:
            start_id: Start verification from this ID
            limit: Maximum entries to verify
            
        Returns:
            Dict with verification results
        """
        try:
            async with get_db_session() as session:
                query = select(AttackLog).order_by(AttackLog.timestamp).limit(limit)
                if start_id:
                    query = query.where(AttackLog.id >= start_id)
                
                result = await session.execute(query)
                logs = result.scalars().all()
                
                verified = 0
                broken_at = None
                previous_hash = None
                
                for log in logs:
                    if log.previous_hash != previous_hash:
                        broken_at = log.id
                        break
                    previous_hash = log.log_hash
                    verified += 1
                
                return {
                    "verified_count": verified,
                    "total_checked": len(logs),
                    "integrity_valid": broken_at is None,
                    "broken_at_id": str(broken_at) if broken_at else None,
                }
                
        except Exception as e:
            logger.error(f"Chain verification error: {e}")
            return {"error": str(e)}
    
    async def anonymize_ip(self, log_id: UUID) -> bool:
        """
        Anonymize PII in a log entry (GDPR compliance).
        
        Replaces IP address with SHA-256 hash.
        
        Args:
            log_id: Log entry ID
            
        Returns:
            True if successful
        """
        try:
            async with get_db_session() as session:
                result = await session.execute(
                    select(AttackLog).where(AttackLog.id == log_id)
                )
                log = result.scalar_one_or_none()
                
                if log and not log.anonymized:
                    # Hash the IP
                    ip_hash = hashlib.sha256(log.ip_address.encode()).hexdigest()
                    
                    log.ip_address = ip_hash[:32]  # Truncate for storage
                    log.user_agent = hashlib.sha256(
                        (log.user_agent or "").encode()
                    ).hexdigest()[:32]
                    log.anonymized = True
                    
                    await session.commit()
                    logger.info(f"Anonymized log entry: {log_id}")
                    return True
                
                return False
                
        except Exception as e:
            logger.error(f"Anonymization error: {e}")
            return False
    
    async def export_cef(
        self,
        start_time: datetime,
        end_time: datetime,
        limit: int = 10000
    ) -> list[str]:
        """
        Export logs in CEF (Common Event Format) for SIEM.
        
        Args:
            start_time: Start of time range
            end_time: End of time range
            limit: Maximum entries
            
        Returns:
            List of CEF-formatted log lines
        """
        try:
            async with get_db_session() as session:
                result = await session.execute(
                    select(AttackLog)
                    .where(AttackLog.timestamp >= start_time)
                    .where(AttackLog.timestamp <= end_time)
                    .order_by(AttackLog.timestamp)
                    .limit(limit)
                )
                logs = result.scalars().all()
                
                cef_lines = []
                for log in logs:
                    # CEF format: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
                    severity_map = {"LOW": 3, "MEDIUM": 5, "HIGH": 7, "CRITICAL": 10}
                    cef_severity = severity_map.get(log.severity, 5)
                    
                    cef = (
                        f"CEF:0|SentinelAI|WAF|1.0|{log.attack_type}|"
                        f"{log.attack_type}|{cef_severity}|"
                        f"src={log.ip_address} "
                        f"dst={log.endpoint} "
                        f"act={log.action_taken} "
                        f"rt={int(log.timestamp.timestamp() * 1000)} "
                        f"cs1={log.owasp_category or ''} "
                        f"cs1Label=OWASPCategory "
                        f"cs2={log.rule_matched or ''} "
                        f"cs2Label=RuleMatched"
                    )
                    cef_lines.append(cef)
                
                return cef_lines
                
        except Exception as e:
            logger.error(f"CEF export error: {e}")
            return []
    
    async def export_json(
        self,
        start_time: datetime,
        end_time: datetime,
        limit: int = 10000
    ) -> list[dict]:
        """
        Export logs as JSON.
        
        Args:
            start_time: Start of time range
            end_time: End of time range
            limit: Maximum entries
            
        Returns:
            List of log entries as dicts
        """
        try:
            async with get_db_session() as session:
                result = await session.execute(
                    select(AttackLog)
                    .where(AttackLog.timestamp >= start_time)
                    .where(AttackLog.timestamp <= end_time)
                    .order_by(AttackLog.timestamp)
                    .limit(limit)
                )
                logs = result.scalars().all()
                
                return [
                    {
                        "id": str(log.id),
                        "timestamp": log.timestamp.isoformat(),
                        "ip_address": log.ip_address,
                        "country": log.country,
                        "city": log.city,
                        "attack_type": log.attack_type,
                        "owasp_category": log.owasp_category,
                        "severity": log.severity,
                        "endpoint": log.endpoint,
                        "http_method": log.http_method,
                        "blocked": log.blocked,
                        "ml_score": log.ml_score,
                        "rule_matched": log.rule_matched,
                    }
                    for log in logs
                ]
                
        except Exception as e:
            logger.error(f"JSON export error: {e}")
            return []
    
    async def apply_retention_policy(self, retention_days: int = None) -> int:
        """
        Delete logs older than retention period.
        
        Args:
            retention_days: Days to retain (uses settings if not provided)
            
        Returns:
            Number of deleted entries
        """
        if retention_days is None:
            retention_days = self.settings.log_retention_days
        
        try:
            async with get_db_session() as session:
                cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
                
                result = await session.execute(
                    text("DELETE FROM attack_logs WHERE timestamp < :cutoff"),
                    {"cutoff": cutoff}
                )
                
                deleted = result.rowcount
                await session.commit()
                
                if deleted > 0:
                    logger.info(f"Retention policy: deleted {deleted} logs older than {retention_days} days")
                
                return deleted
                
        except Exception as e:
            logger.error(f"Retention policy error: {e}")
            return 0
    
    async def get_statistics(
        self,
        start_time: datetime,
        end_time: datetime
    ) -> dict:
        """
        Get log statistics for a time period.
        
        Args:
            start_time: Start of time range
            end_time: End of time range
            
        Returns:
            Dict with statistics
        """
        try:
            async with get_db_session() as session:
                # Total attacks
                total_result = await session.execute(
                    select(func.count(AttackLog.id))
                    .where(AttackLog.timestamp >= start_time)
                    .where(AttackLog.timestamp <= end_time)
                )
                total = total_result.scalar() or 0
                
                # Blocked attacks
                blocked_result = await session.execute(
                    select(func.count(AttackLog.id))
                    .where(AttackLog.timestamp >= start_time)
                    .where(AttackLog.timestamp <= end_time)
                    .where(AttackLog.blocked == True)
                )
                blocked = blocked_result.scalar() or 0
                
                # By attack type
                type_result = await session.execute(
                    select(AttackLog.attack_type, func.count(AttackLog.id))
                    .where(AttackLog.timestamp >= start_time)
                    .where(AttackLog.timestamp <= end_time)
                    .group_by(AttackLog.attack_type)
                    .order_by(func.count(AttackLog.id).desc())
                    .limit(10)
                )
                by_type = {row[0]: row[1] for row in type_result.all()}
                
                # By severity
                severity_result = await session.execute(
                    select(AttackLog.severity, func.count(AttackLog.id))
                    .where(AttackLog.timestamp >= start_time)
                    .where(AttackLog.timestamp <= end_time)
                    .group_by(AttackLog.severity)
                )
                by_severity = {row[0]: row[1] for row in severity_result.all()}
                
                # Top IPs
                ip_result = await session.execute(
                    select(AttackLog.ip_address, func.count(AttackLog.id))
                    .where(AttackLog.timestamp >= start_time)
                    .where(AttackLog.timestamp <= end_time)
                    .group_by(AttackLog.ip_address)
                    .order_by(func.count(AttackLog.id).desc())
                    .limit(10)
                )
                top_ips = {row[0]: row[1] for row in ip_result.all()}
                
                return {
                    "total_attacks": total,
                    "blocked_attacks": blocked,
                    "block_rate": blocked / max(total, 1) * 100,
                    "by_attack_type": by_type,
                    "by_severity": by_severity,
                    "top_attacking_ips": top_ips,
                }
                
        except Exception as e:
            logger.error(f"Statistics error: {e}")
            return {}


# Import timedelta for retention
from datetime import timedelta
