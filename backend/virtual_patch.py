"""
SentinelAI Virtual Patching Module

Zero-day protection with CVE-based virtual patches.

Module 7: Virtual Patching
"""

import logging
import re
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from config import Settings
from database import get_db_session
from models import VirtualPatch as VirtualPatchModel
from schemas import (
    AttackType,
    DetectionResult,
    NormalisedRequest,
    OWASPCategory,
    Severity,
    VirtualPatch,
    WAFAction,
)

logger = logging.getLogger("sentinelai.virtual_patch")


class VirtualPatchManager:
    """
    Virtual patch management for zero-day protection.
    
    Features:
    - CVE-based patch rules
    - Pattern-based endpoint + payload matching
    - Automatic expiration
    - Hot-reload without restart
    """
    
    def __init__(self, settings: Settings):
        """
        Initialize virtual patch manager.
        
        Args:
            settings: Application settings
        """
        self.settings = settings
        self.patches: list[dict] = []
        self.compiled_patches: list[dict] = []
    
    async def load_patches(self) -> int:
        """
        Load all active virtual patches from database.
        
        Returns:
            Number of patches loaded
        """
        try:
            async with get_db_session() as session:
                now = datetime.now(timezone.utc)
                
                result = await session.execute(
                    select(VirtualPatchModel)
                    .where(VirtualPatchModel.enabled == True)
                    .where(
                        (VirtualPatchModel.expires_at == None) |
                        (VirtualPatchModel.expires_at > now)
                    )
                )
                patches = result.scalars().all()
                
                self.patches = []
                self.compiled_patches = []
                
                for patch in patches:
                    patch_dict = {
                        "id": patch.id,
                        "name": patch.name,
                        "cve_id": patch.cve_id,
                        "endpoint_pattern": patch.endpoint_pattern,
                        "param_pattern": patch.param_pattern,
                        "payload_pattern": patch.payload_pattern,
                        "http_methods": patch.http_methods or ["GET", "POST", "PUT", "DELETE"],
                        "action": patch.action,
                        "severity": patch.severity,
                    }
                    
                    self.patches.append(patch_dict)
                    
                    # Compile patterns
                    compiled = {
                        **patch_dict,
                        "endpoint_re": re.compile(patch.endpoint_pattern, re.IGNORECASE),
                        "param_re": re.compile(patch.param_pattern, re.IGNORECASE) if patch.param_pattern else None,
                        "payload_re": re.compile(patch.payload_pattern, re.IGNORECASE) if patch.payload_pattern else None,
                    }
                    self.compiled_patches.append(compiled)
                
                logger.info(f"Loaded {len(self.patches)} virtual patches")
                return len(self.patches)
                
        except Exception as e:
            logger.error(f"Failed to load virtual patches: {e}")
            return 0
    
    async def check(self, request: NormalisedRequest) -> Optional[DetectionResult]:
        """
        Check request against virtual patches.
        
        Args:
            request: Normalised request
            
        Returns:
            DetectionResult if patch matches
        """
        for patch in self.compiled_patches:
            # Check HTTP method
            if request.method not in patch["http_methods"]:
                continue
            
            # Check endpoint pattern
            if not patch["endpoint_re"].search(request.path):
                continue
            
            # Check param pattern (if defined)
            if patch["param_re"]:
                param_text = request.query_string + str(request.body_json or {})
                if not patch["param_re"].search(param_text):
                    continue
            
            # Check payload pattern (if defined)
            if patch["payload_re"]:
                if not patch["payload_re"].search(request.payload_normalised):
                    continue
            
            # All patterns matched - this is a hit
            logger.warning(
                f"Virtual patch triggered: {patch['id']} "
                f"({patch['cve_id'] or 'no CVE'}) for {request.path}"
            )
            
            return DetectionResult(
                is_attack=True,
                action=WAFAction(patch["action"]),
                attack_types=[AttackType.VIRTUAL_PATCH],
                owasp_categories=[OWASPCategory.A06_VULNERABLE_COMPONENTS],
                severity=Severity(patch["severity"]),
                matched_rules=[patch["id"]],
                matched_patterns=[patch["name"]],
                detection_source=f"virtual_patch:{patch['cve_id'] or patch['id']}",
            )
        
        return None
    
    async def add_patch(
        self,
        patch_id: str,
        name: str,
        endpoint_pattern: str,
        cve_id: Optional[str] = None,
        description: str = "",
        param_pattern: Optional[str] = None,
        payload_pattern: Optional[str] = None,
        http_methods: Optional[list[str]] = None,
        action: str = "BLOCK",
        severity: str = "HIGH",
        expires_at: Optional[datetime] = None,
        applied_by: str = "admin",
    ) -> bool:
        """
        Add a new virtual patch.
        
        Args:
            patch_id: Unique patch ID
            name: Patch name
            endpoint_pattern: Regex pattern for endpoint
            cve_id: Optional CVE reference
            description: Patch description
            param_pattern: Optional parameter pattern
            payload_pattern: Optional payload pattern
            http_methods: List of HTTP methods to match
            action: Action to take (BLOCK, MONITOR)
            severity: Severity level
            expires_at: Optional expiration date
            applied_by: Who applied the patch
            
        Returns:
            True if added successfully
        """
        try:
            async with get_db_session() as session:
                patch = VirtualPatchModel(
                    id=patch_id,
                    name=name,
                    cve_id=cve_id,
                    description=description,
                    endpoint_pattern=endpoint_pattern,
                    param_pattern=param_pattern,
                    payload_pattern=payload_pattern,
                    http_methods=http_methods or ["GET", "POST", "PUT", "DELETE"],
                    action=action,
                    severity=severity,
                    enabled=True,
                    applied_at=datetime.now(timezone.utc),
                    expires_at=expires_at,
                    applied_by=applied_by,
                )
                
                session.add(patch)
                await session.commit()
                
                # Reload patches
                await self.load_patches()
                
                logger.info(f"Added virtual patch: {patch_id} ({cve_id or 'no CVE'})")
                return True
                
        except Exception as e:
            logger.error(f"Failed to add virtual patch: {e}")
            return False
    
    async def remove_patch(self, patch_id: str) -> bool:
        """
        Remove a virtual patch.
        
        Args:
            patch_id: Patch ID to remove
            
        Returns:
            True if removed
        """
        try:
            async with get_db_session() as session:
                result = await session.execute(
                    select(VirtualPatchModel).where(VirtualPatchModel.id == patch_id)
                )
                patch = result.scalar_one_or_none()
                
                if patch:
                    await session.delete(patch)
                    await session.commit()
                    
                    # Reload patches
                    await self.load_patches()
                    
                    logger.info(f"Removed virtual patch: {patch_id}")
                    return True
                
                return False
                
        except Exception as e:
            logger.error(f"Failed to remove virtual patch: {e}")
            return False
    
    async def toggle_patch(self, patch_id: str, enabled: bool) -> bool:
        """
        Enable or disable a virtual patch.
        
        Args:
            patch_id: Patch ID
            enabled: New enabled state
            
        Returns:
            True if updated
        """
        try:
            async with get_db_session() as session:
                result = await session.execute(
                    select(VirtualPatchModel).where(VirtualPatchModel.id == patch_id)
                )
                patch = result.scalar_one_or_none()
                
                if patch:
                    patch.enabled = enabled
                    await session.commit()
                    
                    # Reload patches
                    await self.load_patches()
                    
                    logger.info(f"{'Enabled' if enabled else 'Disabled'} virtual patch: {patch_id}")
                    return True
                
                return False
                
        except Exception as e:
            logger.error(f"Failed to toggle virtual patch: {e}")
            return False
    
    async def get_all_patches(self) -> list[dict]:
        """
        Get all virtual patches.
        
        Returns:
            List of patch dictionaries
        """
        try:
            async with get_db_session() as session:
                result = await session.execute(
                    select(VirtualPatchModel).order_by(VirtualPatchModel.applied_at.desc())
                )
                patches = result.scalars().all()
                
                return [
                    {
                        "id": p.id,
                        "name": p.name,
                        "cve_id": p.cve_id,
                        "description": p.description,
                        "endpoint_pattern": p.endpoint_pattern,
                        "param_pattern": p.param_pattern,
                        "payload_pattern": p.payload_pattern,
                        "http_methods": p.http_methods,
                        "action": p.action,
                        "severity": p.severity,
                        "enabled": p.enabled,
                        "applied_at": p.applied_at.isoformat() if p.applied_at else None,
                        "expires_at": p.expires_at.isoformat() if p.expires_at else None,
                        "applied_by": p.applied_by,
                    }
                    for p in patches
                ]
                
        except Exception as e:
            logger.error(f"Failed to get virtual patches: {e}")
            return []


# Pre-defined patches for common CVEs
COMMON_PATCHES = [
    {
        "id": "CVE-2021-44228",
        "name": "Log4j RCE (Log4Shell)",
        "cve_id": "CVE-2021-44228",
        "description": "Log4j JNDI injection leading to RCE",
        "endpoint_pattern": ".*",
        "payload_pattern": r"\$\{jndi:|:\$\{lower:|:\$\{upper:|:\$\{env:|:\$\{sys:",
        "severity": "CRITICAL",
    },
    {
        "id": "CVE-2021-26855",
        "name": "Microsoft Exchange SSRF (ProxyLogon)",
        "cve_id": "CVE-2021-26855",
        "description": "Exchange Server SSRF vulnerability",
        "endpoint_pattern": r"/ecp/|/owa/|/autodiscover/",
        "payload_pattern": r"X-BEResource|X-AnchorMailbox",
        "severity": "CRITICAL",
    },
    {
        "id": "CVE-2023-34362",
        "name": "MOVEit SQL Injection",
        "cve_id": "CVE-2023-34362",
        "description": "MOVEit Transfer SQL injection",
        "endpoint_pattern": r"/moveitisapi/moveitisapi\.dll",
        "param_pattern": r"InstID=",
        "severity": "CRITICAL",
    },
]
