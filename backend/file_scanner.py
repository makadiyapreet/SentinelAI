"""
SentinelAI File Upload Security Module

MIME type validation, magic byte verification, and malware scanning.

Module 8: File Upload Security
"""

import hashlib
import logging
import re
from datetime import datetime, timezone
from typing import Optional, Tuple
from uuid import uuid4

import redis.asyncio as aioredis

from config import Settings
from schemas import Severity

logger = logging.getLogger("sentinelai.file_scanner")


# Magic bytes for common file types
MAGIC_BYTES = {
    # Images
    b'\xFF\xD8\xFF': ('image/jpeg', ['.jpg', '.jpeg']),
    b'\x89PNG\r\n\x1a\n': ('image/png', ['.png']),
    b'GIF87a': ('image/gif', ['.gif']),
    b'GIF89a': ('image/gif', ['.gif']),
    b'RIFF': ('image/webp', ['.webp']),  # Followed by WEBP
    b'BM': ('image/bmp', ['.bmp']),
    
    # Documents
    b'%PDF': ('application/pdf', ['.pdf']),
    b'PK\x03\x04': ('application/zip', ['.zip', '.docx', '.xlsx', '.pptx', '.odt']),
    b'\xD0\xCF\x11\xE0': ('application/msword', ['.doc', '.xls', '.ppt']),
    
    # Archives
    b'\x1f\x8b': ('application/gzip', ['.gz', '.tgz']),
    b'Rar!\x1a\x07': ('application/x-rar', ['.rar']),
    b'7z\xBC\xAF\x27\x1C': ('application/x-7z-compressed', ['.7z']),
    
    # Executables (dangerous)
    b'MZ': ('application/x-executable', ['.exe', '.dll']),
    b'\x7fELF': ('application/x-executable', ['.elf', '']),
    
    # Scripts (dangerous)
    b'#!': ('text/x-script', ['.sh', '.py', '.pl', '.rb']),
}

# Dangerous MIME types that should be blocked
DANGEROUS_MIME_TYPES = {
    'application/x-php',
    'application/x-httpd-php',
    'application/x-executable',
    'application/x-msdownload',
    'application/x-msdos-program',
    'application/x-sh',
    'application/x-csh',
    'text/x-php',
    'text/x-python',
    'text/x-perl',
    'text/x-shellscript',
}

# Dangerous file extensions
DANGEROUS_EXTENSIONS = {
    '.php', '.php3', '.php4', '.php5', '.phtml', '.phar',
    '.exe', '.dll', '.bat', '.cmd', '.com', '.msi',
    '.sh', '.bash', '.zsh', '.csh',
    '.py', '.pyc', '.pyo',
    '.pl', '.pm', '.cgi',
    '.rb', '.erb',
    '.jsp', '.jspx', '.asp', '.aspx',
    '.htaccess', '.htpasswd',
    '.jar', '.war', '.ear',
}

# Default allowed extensions
DEFAULT_ALLOWED_EXTENSIONS = {
    '.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp', '.ico',
    '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
    '.txt', '.csv', '.json', '.xml',
    '.zip', '.tar', '.gz',
    '.mp3', '.mp4', '.wav', '.avi', '.mov',
}

# Malicious content patterns
MALICIOUS_PATTERNS = [
    # PHP code
    (rb'<\?php', 'php_code'),
    (rb'<\?=', 'php_short_tag'),
    (rb'<\?(?!xml)', 'php_tag'),
    
    # Script tags in files
    (rb'<script[^>]*>', 'script_tag'),
    (rb'javascript:', 'javascript_protocol'),
    
    # Shell commands
    (rb'#!/bin/(ba)?sh', 'shell_shebang'),
    (rb'eval\s*\(', 'eval_function'),
    (rb'exec\s*\(', 'exec_function'),
    (rb'system\s*\(', 'system_function'),
    (rb'passthru\s*\(', 'passthru_function'),
    (rb'shell_exec\s*\(', 'shell_exec_function'),
    
    # Base64 encoded PHP
    (rb'base64_decode\s*\(', 'base64_decode'),
    
    # Web shells patterns
    (rb'c99shell', 'c99_webshell'),
    (rb'r57shell', 'r57_webshell'),
    (rb'FilesMan', 'filesman_webshell'),
    (rb'WSO\s+\d', 'wso_webshell'),
    
    # SQL injection in files
    (rb"(?:UNION\s+(?:ALL\s+)?SELECT|INSERT\s+INTO|UPDATE\s+.+\s+SET)", 'sql_injection'),
]


class FileScanner:
    """
    File upload security scanner.
    
    Features:
    - MIME type validation
    - Magic byte verification
    - Extension whitelist/blacklist
    - Malicious content scanning
    - File hash caching to avoid rescanning
    """
    
    PREFIX_SCAN_CACHE = "waf:file_scan:"
    
    def __init__(
        self,
        redis_client: Optional[aioredis.Redis],
        settings: Settings
    ):
        """
        Initialize file scanner.
        
        Args:
            redis_client: Redis client for caching
            settings: Application settings
        """
        self.redis = redis_client
        self.settings = settings
        self.allowed_extensions = DEFAULT_ALLOWED_EXTENSIONS.copy()
        self.max_file_size = settings.max_payload_size
        
        # Compile malicious patterns
        self.malicious_compiled = [
            (re.compile(pattern, re.IGNORECASE), name)
            for pattern, name in MALICIOUS_PATTERNS
        ]
    
    async def scan_file(
        self,
        file_content: bytes,
        filename: str,
        declared_mime: Optional[str] = None,
        ip_address: str = "unknown",
    ) -> dict:
        """
        Scan uploaded file for security issues.
        
        Args:
            file_content: File content bytes
            filename: Original filename
            declared_mime: MIME type declared by client
            ip_address: Uploader's IP
            
        Returns:
            Scan result dict
        """
        result = {
            "filename": filename,
            "size": len(file_content),
            "hash": hashlib.sha256(file_content).hexdigest(),
            "scan_result": "clean",
            "threats": [],
            "blocked": False,
            "severity": None,
        }
        
        # Check cache first
        cached = await self._get_cached_result(result["hash"])
        if cached:
            logger.debug(f"Using cached scan result for {filename}")
            return cached
        
        # Check file size
        if len(file_content) > self.max_file_size:
            result["scan_result"] = "blocked"
            result["threats"].append("file_too_large")
            result["blocked"] = True
            result["severity"] = Severity.MEDIUM.value
            return result
        
        # Extract and validate extension
        ext = self._get_extension(filename)
        result["extension"] = ext
        
        if ext.lower() in DANGEROUS_EXTENSIONS:
            result["scan_result"] = "malicious"
            result["threats"].append(f"dangerous_extension:{ext}")
            result["blocked"] = True
            result["severity"] = Severity.CRITICAL.value
            logger.warning(f"Blocked dangerous extension: {filename} from {ip_address}")
            return result
        
        if ext and ext.lower() not in self.allowed_extensions:
            result["scan_result"] = "blocked"
            result["threats"].append(f"disallowed_extension:{ext}")
            result["blocked"] = True
            result["severity"] = Severity.MEDIUM.value
            return result
        
        # Detect MIME from magic bytes
        detected_mime, valid_extensions = self._detect_mime(file_content)
        result["detected_mime"] = detected_mime
        result["declared_mime"] = declared_mime
        
        # Check for dangerous MIME types
        if detected_mime in DANGEROUS_MIME_TYPES:
            result["scan_result"] = "malicious"
            result["threats"].append(f"dangerous_mime:{detected_mime}")
            result["blocked"] = True
            result["severity"] = Severity.CRITICAL.value
            logger.warning(f"Blocked dangerous MIME type: {detected_mime} in {filename}")
            return result
        
        # Verify extension matches MIME
        if detected_mime and valid_extensions:
            if ext and ext.lower() not in valid_extensions:
                result["scan_result"] = "suspicious"
                result["threats"].append("mime_extension_mismatch")
                result["severity"] = Severity.HIGH.value
        
        # Check for MIME mismatch with declared
        if declared_mime and detected_mime:
            if not self._mime_compatible(declared_mime, detected_mime):
                result["threats"].append("declared_mime_mismatch")
        
        # Scan for malicious content
        content_threats = self._scan_content(file_content)
        if content_threats:
            result["scan_result"] = "malicious"
            result["threats"].extend(content_threats)
            result["blocked"] = True
            result["severity"] = Severity.CRITICAL.value
            logger.warning(f"Malicious content in {filename}: {content_threats}")
        
        # Cache result
        await self._cache_result(result["hash"], result)
        
        return result
    
    def _get_extension(self, filename: str) -> str:
        """Extract file extension."""
        if '.' in filename:
            ext = '.' + filename.rsplit('.', 1)[-1].lower()
            # Handle double extensions like .php.jpg
            parts = filename.rsplit('.', 2)
            if len(parts) > 2:
                double_ext = '.' + parts[-2].lower()
                if double_ext in DANGEROUS_EXTENSIONS:
                    return double_ext
            return ext
        return ''
    
    def _detect_mime(self, content: bytes) -> Tuple[Optional[str], Optional[list]]:
        """
        Detect MIME type from magic bytes.
        
        Args:
            content: File content
            
        Returns:
            Tuple of (mime_type, valid_extensions)
        """
        for magic, (mime, extensions) in MAGIC_BYTES.items():
            if content.startswith(magic):
                return mime, extensions
        
        # Check for text files
        try:
            content[:1024].decode('utf-8')
            return 'text/plain', ['.txt']
        except UnicodeDecodeError:
            pass
        
        return None, None
    
    def _mime_compatible(self, declared: str, detected: str) -> bool:
        """Check if declared and detected MIME types are compatible."""
        # Exact match
        if declared == detected:
            return True
        
        # ZIP-based formats
        if detected == 'application/zip':
            if declared in ('application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                          'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                          'application/vnd.openxmlformats-officedocument.presentationml.presentation',
                          'application/epub+zip'):
                return True
        
        # Image subtypes
        if declared.startswith('image/') and detected.startswith('image/'):
            return True
        
        return False
    
    def _scan_content(self, content: bytes) -> list[str]:
        """
        Scan file content for malicious patterns.
        
        Args:
            content: File content bytes
            
        Returns:
            List of threat names found
        """
        threats = []
        
        # Check first 1MB for performance
        scan_content = content[:1024 * 1024]
        
        for pattern, threat_name in self.malicious_compiled:
            if pattern.search(scan_content):
                threats.append(threat_name)
        
        return threats
    
    async def _get_cached_result(self, file_hash: str) -> Optional[dict]:
        """Get cached scan result."""
        if not self.redis:
            return None
        
        try:
            key = f"{self.PREFIX_SCAN_CACHE}{file_hash}"
            data = await self.redis.get(key)
            if data:
                import json
                return json.loads(data)
        except Exception:
            pass
        
        return None
    
    async def _cache_result(self, file_hash: str, result: dict) -> None:
        """Cache scan result."""
        if not self.redis:
            return
        
        try:
            import json
            key = f"{self.PREFIX_SCAN_CACHE}{file_hash}"
            await self.redis.set(
                key,
                json.dumps(result),
                ex=86400 * 7  # 7 days
            )
        except Exception as e:
            logger.error(f"Failed to cache scan result: {e}")
    
    def add_allowed_extension(self, ext: str) -> None:
        """Add an allowed extension."""
        if not ext.startswith('.'):
            ext = '.' + ext
        self.allowed_extensions.add(ext.lower())
    
    def remove_allowed_extension(self, ext: str) -> None:
        """Remove an allowed extension."""
        if not ext.startswith('.'):
            ext = '.' + ext
        self.allowed_extensions.discard(ext.lower())
    
    def get_allowed_extensions(self) -> set[str]:
        """Get current allowed extensions."""
        return self.allowed_extensions.copy()
