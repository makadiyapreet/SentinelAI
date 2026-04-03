"""
SentinelAI - Database Rule Seeding Script

Populates the database with initial WAF rules covering OWASP Top 10.
"""

import asyncio
import sys
import os
from datetime import datetime, timezone
from uuid import uuid4

# Add parent directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'backend'))


INITIAL_RULES = [
    # SQL Injection Rules
    {
        "id": "SQL-001",
        "name": "SQL Injection - Basic OR Bypass",
        "description": "Detects basic SQL injection attempts using OR conditions",
        "pattern": r"(?i)(\bor\b\s*[\'\"]?\s*\d+\s*[=<>]+\s*\d+|\bor\b\s*[\'\"]?[^\'\"]+[\'\"]?\s*[=<>]+\s*[\'\"]?[^\'\"]+[\'\"]?)",
        "attack_type": "SQL_INJECTION",
        "owasp_category": "A03",
        "severity": "CRITICAL",
        "targets": ["query", "body"],
        "enabled": True,
    },
    {
        "id": "SQL-002",
        "name": "SQL Injection - UNION SELECT",
        "description": "Detects UNION SELECT statements used for data extraction",
        "pattern": r"(?i)(\bunion\b\s+\bselect\b|\bunion\b\s+\ball\b\s+\bselect\b)",
        "attack_type": "SQL_INJECTION",
        "owasp_category": "A03",
        "severity": "CRITICAL",
        "targets": ["query", "body"],
        "enabled": True,
    },
    {
        "id": "SQL-003",
        "name": "SQL Injection - Comment Injection",
        "description": "Detects SQL comment sequences used to truncate queries",
        "pattern": r"(--|#|/\*|\*/)",
        "attack_type": "SQL_INJECTION",
        "owasp_category": "A03",
        "severity": "HIGH",
        "targets": ["query", "body"],
        "enabled": True,
    },
    {
        "id": "SQL-004",
        "name": "SQL Injection - Time-based Blind",
        "description": "Detects time-based blind SQL injection techniques",
        "pattern": r"(?i)(\bsleep\s*\(|\bbenchmark\s*\(|\bwaitfor\s+delay\b|\bpg_sleep\s*\()",
        "attack_type": "SQL_INJECTION",
        "owasp_category": "A03",
        "severity": "CRITICAL",
        "targets": ["query", "body"],
        "enabled": True,
    },
    {
        "id": "SQL-005",
        "name": "SQL Injection - Stacked Queries",
        "description": "Detects stacked SQL queries with dangerous statements",
        "pattern": r"(?i)(;\s*\b(drop|delete|update|insert|alter|create|truncate)\b)",
        "attack_type": "SQL_INJECTION",
        "owasp_category": "A03",
        "severity": "CRITICAL",
        "targets": ["query", "body"],
        "enabled": True,
    },
    
    # XSS Rules
    {
        "id": "XSS-001",
        "name": "XSS - Script Tags",
        "description": "Detects script tag injection attempts",
        "pattern": r"(?i)(<script[^>]*>|</script>)",
        "attack_type": "XSS",
        "owasp_category": "A03",
        "severity": "CRITICAL",
        "targets": ["query", "body", "headers"],
        "enabled": True,
    },
    {
        "id": "XSS-002",
        "name": "XSS - Event Handlers",
        "description": "Detects JavaScript event handler injection",
        "pattern": r"(?i)(\bon\w+\s*=)",
        "attack_type": "XSS",
        "owasp_category": "A03",
        "severity": "HIGH",
        "targets": ["query", "body"],
        "enabled": True,
    },
    {
        "id": "XSS-003",
        "name": "XSS - JavaScript Protocol",
        "description": "Detects javascript: protocol injection",
        "pattern": r"(?i)(javascript\s*:)",
        "attack_type": "XSS",
        "owasp_category": "A03",
        "severity": "HIGH",
        "targets": ["query", "body"],
        "enabled": True,
    },
    {
        "id": "XSS-004",
        "name": "XSS - SVG/IMG Injection",
        "description": "Detects SVG and IMG tag injection with event handlers",
        "pattern": r"(?i)(<(svg|img|iframe|object|embed)[^>]*(onload|onerror|onmouseover)[^>]*>)",
        "attack_type": "XSS",
        "owasp_category": "A03",
        "severity": "HIGH",
        "targets": ["query", "body"],
        "enabled": True,
    },
    
    # Command Injection Rules
    {
        "id": "CMD-001",
        "name": "Command Injection - Shell Operators",
        "description": "Detects shell command chaining operators",
        "pattern": r"(;\s*\w+|&&\s*\w+|\|\s*\w+|\|\|\s*\w+)",
        "attack_type": "COMMAND_INJECTION",
        "owasp_category": "A03",
        "severity": "CRITICAL",
        "targets": ["query", "body"],
        "enabled": True,
    },
    {
        "id": "CMD-002",
        "name": "Command Injection - Backticks",
        "description": "Detects command substitution via backticks",
        "pattern": r"(`[^`]+`)",
        "attack_type": "COMMAND_INJECTION",
        "owasp_category": "A03",
        "severity": "CRITICAL",
        "targets": ["query", "body"],
        "enabled": True,
    },
    {
        "id": "CMD-003",
        "name": "Command Injection - $() Substitution",
        "description": "Detects command substitution via $()",
        "pattern": r"(\$\([^)]+\))",
        "attack_type": "COMMAND_INJECTION",
        "owasp_category": "A03",
        "severity": "CRITICAL",
        "targets": ["query", "body"],
        "enabled": True,
    },
    
    # Path Traversal Rules
    {
        "id": "PATH-001",
        "name": "Path Traversal - Dot-Dot-Slash",
        "description": "Detects directory traversal sequences",
        "pattern": r"(\.\./|\.\.\\)",
        "attack_type": "PATH_TRAVERSAL",
        "owasp_category": "A01",
        "severity": "HIGH",
        "targets": ["path", "query", "body"],
        "enabled": True,
    },
    {
        "id": "PATH-002",
        "name": "Path Traversal - URL Encoded",
        "description": "Detects URL-encoded directory traversal",
        "pattern": r"(%2e%2e[%2f%5c]|%252e%252e%252f)",
        "attack_type": "PATH_TRAVERSAL",
        "owasp_category": "A01",
        "severity": "HIGH",
        "targets": ["path", "query"],
        "enabled": True,
    },
    
    # SSRF Rules
    {
        "id": "SSRF-001",
        "name": "SSRF - Localhost Access",
        "description": "Detects attempts to access localhost",
        "pattern": r"(?i)(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])",
        "attack_type": "SSRF",
        "owasp_category": "A10",
        "severity": "CRITICAL",
        "targets": ["query", "body"],
        "enabled": True,
    },
    {
        "id": "SSRF-002",
        "name": "SSRF - Cloud Metadata",
        "description": "Detects attempts to access cloud metadata services",
        "pattern": r"(?i)(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)",
        "attack_type": "SSRF",
        "owasp_category": "A10",
        "severity": "CRITICAL",
        "targets": ["query", "body"],
        "enabled": True,
    },
    {
        "id": "SSRF-003",
        "name": "SSRF - Internal Networks",
        "description": "Detects attempts to access RFC1918 private networks",
        "pattern": r"(?i)(192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)",
        "attack_type": "SSRF",
        "owasp_category": "A10",
        "severity": "HIGH",
        "targets": ["query", "body"],
        "enabled": True,
    },
    {
        "id": "SSRF-004",
        "name": "SSRF - Dangerous Protocols",
        "description": "Detects dangerous protocol handlers",
        "pattern": r"(?i)((file|gopher|dict|ftp|ldap|tftp)://)",
        "attack_type": "SSRF",
        "owasp_category": "A10",
        "severity": "CRITICAL",
        "targets": ["query", "body"],
        "enabled": True,
    },
    
    # Security Misconfiguration Rules
    {
        "id": "CONFIG-001",
        "name": "Sensitive File Access - Environment Files",
        "description": "Detects attempts to access environment configuration files",
        "pattern": r"(?i)(/\.env|/\.env\.\w+|/\.htaccess|/\.htpasswd)",
        "attack_type": "SECURITY_MISCONFIGURATION",
        "owasp_category": "A05",
        "severity": "CRITICAL",
        "targets": ["path"],
        "enabled": True,
    },
    {
        "id": "CONFIG-002",
        "name": "Sensitive File Access - Git/SVN",
        "description": "Detects attempts to access version control directories",
        "pattern": r"(?i)(/\.git/|/\.svn/|/\.hg/)",
        "attack_type": "SECURITY_MISCONFIGURATION",
        "owasp_category": "A05",
        "severity": "CRITICAL",
        "targets": ["path"],
        "enabled": True,
    },
    {
        "id": "CONFIG-003",
        "name": "Sensitive File Access - Backup Files",
        "description": "Detects attempts to access backup and config files",
        "pattern": r"(?i)(\.(bak|backup|sql|dump|old|orig|config|cfg|ini|log)$|/backup|/config\.)",
        "attack_type": "SECURITY_MISCONFIGURATION",
        "owasp_category": "A05",
        "severity": "HIGH",
        "targets": ["path"],
        "enabled": True,
    },
    
    # JWT Attack Rules
    {
        "id": "JWT-001",
        "name": "JWT - Algorithm None Attack",
        "description": "Detects JWT algorithm confusion attacks",
        "pattern": r'(?i)("alg"\s*:\s*"none"|alg:\s*none)',
        "attack_type": "AUTH_BYPASS",
        "owasp_category": "A08",
        "severity": "CRITICAL",
        "targets": ["headers", "body"],
        "enabled": True,
    },
    
    # Sensitive Data Exposure Rules
    {
        "id": "DATA-001",
        "name": "Sensitive Data in URL - Credentials",
        "description": "Detects sensitive credentials in URL parameters",
        "pattern": r"(?i)(password=|passwd=|pwd=|secret=|token=|api_?key=|auth=)",
        "attack_type": "SENSITIVE_DATA_EXPOSURE",
        "owasp_category": "A02",
        "severity": "MEDIUM",
        "targets": ["query"],
        "enabled": True,
    },
]


async def seed_rules():
    """Seed the database with initial WAF rules."""
    try:
        from database import get_db_session, init_db
        from models import WAFRule
        from sqlalchemy import select

        # Initialize database
        await init_db()

        async with get_db_session() as session:
            # Check if rules already exist
            result = await session.execute(select(WAFRule).limit(1))
            existing = result.scalar_one_or_none()

            if existing:
                print("Rules already seeded. Skipping...")
                return

            # Insert rules
            for rule_data in INITIAL_RULES:
                rule = WAFRule(
                    id=rule_data["id"],
                    name=rule_data["name"],
                    description=rule_data["description"],
                    pattern=rule_data["pattern"],
                    pattern_type="regex",
                    attack_type=rule_data["attack_type"],
                    owasp_category=rule_data["owasp_category"],
                    severity=rule_data["severity"],
                    targets=rule_data["targets"],
                    enabled=rule_data["enabled"],
                    mode="BLOCK",
                    created_at=datetime.now(timezone.utc),
                )
                session.add(rule)

            print(f"Successfully seeded {len(INITIAL_RULES)} WAF rules!")
            
    except ImportError as e:
        print(f"Cannot import database modules: {e}")
        print("Make sure you have all dependencies installed and .env configured.")
        sys.exit(1)
    except Exception as e:
        print(f"Error seeding rules: {e}")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(seed_rules())
