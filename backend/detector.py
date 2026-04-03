"""
SentinelAI Detection Engine

Rule-based and ML-powered detection engine covering OWASP Top 10 (2021).
Implements regex pattern matching, ML anomaly detection, and ensemble decision making.

Modules covered:
- Module 2: Rule-Based Detection Engine
- Module 3: ML Anomaly Detection (integration)
"""

import asyncio
import logging
import math
import re
from collections import Counter
from datetime import datetime
from typing import Any, Optional

import numpy as np

from config import Settings
from schemas import (
    AttackType,
    DetectionResult,
    MLFeatureVector,
    NormalisedRequest,
    OWASPCategory,
    Severity,
    WAFAction,
    WAFRule,
)

logger = logging.getLogger("sentinelai.detector")


# =============================================================================
# OWASP Top 10 Detection Rules
# =============================================================================

DETECTION_RULES: list[dict[str, Any]] = [
    # =========================================================================
    # A01:2021 - Broken Access Control
    # =========================================================================
    {
        "id": "A01-001",
        "name": "Path Traversal - Basic",
        "pattern": r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|%2e%2e%5c)",
        "attack_type": AttackType.PATH_TRAVERSAL,
        "owasp": OWASPCategory.A01_BROKEN_ACCESS_CONTROL,
        "severity": Severity.HIGH,
        "targets": ["path", "query", "body"],
    },
    {
        "id": "A01-002",
        "name": "Path Traversal - Encoded",
        "pattern": r"(?:%252e%252e%252f|%c0%ae%c0%ae%c0%af|%uff0e%uff0e%u2215)",
        "attack_type": AttackType.PATH_TRAVERSAL,
        "owasp": OWASPCategory.A01_BROKEN_ACCESS_CONTROL,
        "severity": Severity.HIGH,
        "targets": ["path", "query", "body"],
    },
    {
        "id": "A01-003",
        "name": "Forced Browsing - Admin Paths",
        "pattern": r"(?:^|/)(?:admin|administrator|wp-admin|phpmyadmin|cpanel|manager|backend|console|dashboard/admin)(?:/|$|\?)",
        "attack_type": AttackType.PATH_TRAVERSAL,
        "owasp": OWASPCategory.A01_BROKEN_ACCESS_CONTROL,
        "severity": Severity.MEDIUM,
        "targets": ["path"],
    },
    {
        "id": "A01-004",
        "name": "Forced Browsing - Config Files",
        "pattern": r"(?:^|/)(?:config|backup|\.backup|\.bak|\.old|\.orig|\.save|\.swp|\.tmp|~)(?:\.|/|$)",
        "attack_type": AttackType.PATH_TRAVERSAL,
        "owasp": OWASPCategory.A01_BROKEN_ACCESS_CONTROL,
        "severity": Severity.HIGH,
        "targets": ["path"],
    },
    
    # =========================================================================
    # A02:2021 - Cryptographic Failures
    # =========================================================================
    {
        "id": "A02-001",
        "name": "Sensitive Data in URL - Credentials",
        "pattern": r"(?:password|passwd|pwd|secret|api_key|apikey|token|auth|credential)s?\s*[=:]\s*[^\s&]+",
        "attack_type": AttackType.SENSITIVE_DATA_EXPOSURE,
        "owasp": OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES,
        "severity": Severity.HIGH,
        "targets": ["query", "path"],
    },
    {
        "id": "A02-002",
        "name": "Sensitive Data in URL - PII",
        "pattern": r"(?:ssn|social_security|credit_card|cc_num|card_number|cvv|cvc)\s*[=:]\s*[\d\-]+",
        "attack_type": AttackType.SENSITIVE_DATA_EXPOSURE,
        "owasp": OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES,
        "severity": Severity.CRITICAL,
        "targets": ["query", "path", "body"],
    },
    
    # =========================================================================
    # A03:2021 - Injection
    # =========================================================================
    # SQL Injection
    {
        "id": "A03-SQL-001",
        "name": "SQL Injection - Union Based",
        "pattern": r"(?i)(?:union\s+(?:all\s+)?select|select\s+.*\s+from|insert\s+into|update\s+.*\s+set|delete\s+from)",
        "attack_type": AttackType.SQL_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.CRITICAL,
        "targets": ["query", "body", "headers"],
    },
    {
        "id": "A03-SQL-002",
        "name": "SQL Injection - Boolean Based",
        "pattern": r"(?i)(?:'\s*or\s+'?[\d]+'?\s*[=<>]|'\s*or\s+'[^']*'\s*[=<>]|'\s*and\s+'?[\d]+'?\s*[=<>]|1\s*=\s*1|'=')",
        "attack_type": AttackType.SQL_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.CRITICAL,
        "targets": ["query", "body", "headers"],
    },
    {
        "id": "A03-SQL-003",
        "name": "SQL Injection - Time Based",
        "pattern": r"(?i)(?:sleep\s*\(|benchmark\s*\(|waitfor\s+delay|pg_sleep|dbms_pipe\.receive_message)",
        "attack_type": AttackType.SQL_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.CRITICAL,
        "targets": ["query", "body"],
    },
    {
        "id": "A03-SQL-004",
        "name": "SQL Injection - Stacked Queries",
        "pattern": r"(?i)(?:;\s*(?:drop|truncate|alter|create|rename)\s+(?:table|database|schema|index))",
        "attack_type": AttackType.SQL_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.CRITICAL,
        "targets": ["query", "body"],
    },
    {
        "id": "A03-SQL-005",
        "name": "SQL Injection - Error Based",
        "pattern": r"(?i)(?:extractvalue|updatexml|xmltype|utl_inaddr|ctxsys\.drithsx|dbms_xdb_version)",
        "attack_type": AttackType.SQL_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.HIGH,
        "targets": ["query", "body"],
    },
    {
        "id": "A03-SQL-006",
        "name": "SQL Injection - Comments",
        "pattern": r"(?:/\*.*?\*/|--\s*$|--\s+|#\s*$|;\s*--)",
        "attack_type": AttackType.SQL_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.MEDIUM,
        "targets": ["query", "body"],
    },
    {
        "id": "A03-SQL-007",
        "name": "SQL Injection - MSSQL Specific",
        "pattern": r"(?i)(?:xp_cmdshell|xp_reg|sp_oacreate|sp_oamethod|openrowset|opendatasource)",
        "attack_type": AttackType.SQL_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.CRITICAL,
        "targets": ["query", "body"],
    },
    
    # XSS
    {
        "id": "A03-XSS-001",
        "name": "XSS - Script Tags",
        "pattern": r"(?i)<\s*script[^>]*>|<\s*/\s*script\s*>",
        "attack_type": AttackType.XSS,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.HIGH,
        "targets": ["query", "body", "headers"],
    },
    {
        "id": "A03-XSS-002",
        "name": "XSS - Event Handlers",
        "pattern": r"(?i)(?:on(?:error|load|click|mouse|focus|blur|change|submit|key|touch|drag|scroll|wheel|copy|cut|paste|abort|beforeunload|hashchange|input|invalid|reset|search|select|toggle)\s*=)",
        "attack_type": AttackType.XSS,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.HIGH,
        "targets": ["query", "body", "headers"],
    },
    {
        "id": "A03-XSS-003",
        "name": "XSS - JavaScript Protocol",
        "pattern": r"(?i)(?:javascript\s*:|vbscript\s*:|livescript\s*:|data\s*:text/html)",
        "attack_type": AttackType.XSS,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.HIGH,
        "targets": ["query", "body", "headers"],
    },
    {
        "id": "A03-XSS-004",
        "name": "XSS - DOM Manipulation",
        "pattern": r"(?i)(?:document\.(?:cookie|domain|write|location)|window\.(?:location|open)|\.innerHTML\s*=|eval\s*\(|setTimeout\s*\(|setInterval\s*\()",
        "attack_type": AttackType.XSS,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.HIGH,
        "targets": ["query", "body"],
    },
    {
        "id": "A03-XSS-005",
        "name": "XSS - SVG/Object Tags",
        "pattern": r"(?i)<\s*(?:svg|object|embed|applet|iframe|frame|frameset|form|input|button|textarea|select|option|meta|link|style|img)[^>]*>",
        "attack_type": AttackType.XSS,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.MEDIUM,
        "targets": ["query", "body"],
    },
    
    # Command Injection
    {
        "id": "A03-CMD-001",
        "name": "Command Injection - Shell Operators",
        "pattern": r"(?:;\s*(?:ls|cat|pwd|whoami|id|uname|hostname|ifconfig|netstat|ps|env|wget|curl|nc|ncat|bash|sh|python|perl|ruby|php)|&&\s*(?:ls|cat|pwd|whoami)|(?:\||`)[^|`]*(?:ls|cat|pwd|whoami))",
        "attack_type": AttackType.COMMAND_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.CRITICAL,
        "targets": ["query", "body"],
    },
    {
        "id": "A03-CMD-002",
        "name": "Command Injection - Subshell",
        "pattern": r"(?:\$\([^)]+\)|`[^`]+`|\$\{[^}]+\})",
        "attack_type": AttackType.COMMAND_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.CRITICAL,
        "targets": ["query", "body"],
    },
    {
        "id": "A03-CMD-003",
        "name": "Command Injection - Dangerous Commands",
        "pattern": r"(?:rm\s+-rf|chmod\s+777|chown\s+|mkfs\s+|dd\s+if=|>\s*/dev/|/etc/passwd|/etc/shadow)",
        "attack_type": AttackType.COMMAND_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.CRITICAL,
        "targets": ["query", "body"],
    },
    
    # LDAP Injection
    {
        "id": "A03-LDAP-001",
        "name": "LDAP Injection",
        "pattern": r"(?:\)\s*\(\s*[|&!]|\*\s*\)\s*\(|[|&]\s*\(\s*\w+\s*=\s*\*\s*\))",
        "attack_type": AttackType.LDAP_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.HIGH,
        "targets": ["query", "body"],
    },
    
    # XPath Injection
    {
        "id": "A03-XPATH-001",
        "name": "XPath Injection",
        "pattern": r"(?:'\s*or\s+'|'\s*and\s+'|]\s*\[\s*\(|//\s*\*\s*\[|ancestor::|descendant::|following::|preceding::)",
        "attack_type": AttackType.XPATH_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.HIGH,
        "targets": ["query", "body"],
    },
    
    # NoSQL Injection
    {
        "id": "A03-NOSQL-001",
        "name": "NoSQL Injection - MongoDB Operators",
        "pattern": r"(?:\$(?:where|gt|gte|lt|lte|ne|in|nin|or|and|not|nor|exists|type|mod|regex|text|all|size|elemMatch|meta|slice))",
        "attack_type": AttackType.NOSQL_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.HIGH,
        "targets": ["query", "body"],
    },
    {
        "id": "A03-NOSQL-002",
        "name": "NoSQL Injection - JSON Operators",
        "pattern": r'(?:"\s*\$\w+\s*"\s*:|{\s*"\$\w+")',
        "attack_type": AttackType.NOSQL_INJECTION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.HIGH,
        "targets": ["body"],
    },
    
    # =========================================================================
    # A05:2021 - Security Misconfiguration
    # =========================================================================
    {
        "id": "A05-001",
        "name": "Access to Sensitive Files - Environment",
        "pattern": r"(?:^|/)\.(?:env|env\.\w+|htaccess|htpasswd|git|svn|hg|bzr|DS_Store)(?:/|$)",
        "attack_type": AttackType.SECURITY_MISCONFIGURATION,
        "owasp": OWASPCategory.A05_SECURITY_MISCONFIGURATION,
        "severity": Severity.HIGH,
        "targets": ["path"],
    },
    {
        "id": "A05-002",
        "name": "Access to Sensitive Files - Config",
        "pattern": r"(?:^|/)(?:web\.config|wp-config\.php|config\.php|settings\.php|database\.yml|secrets\.yml|application\.properties)(?:/|$|\?)",
        "attack_type": AttackType.SECURITY_MISCONFIGURATION,
        "owasp": OWASPCategory.A05_SECURITY_MISCONFIGURATION,
        "severity": Severity.HIGH,
        "targets": ["path"],
    },
    {
        "id": "A05-003",
        "name": "Access to Debug Endpoints",
        "pattern": r"(?:^|/)(?:phpinfo|server-status|server-info|debug|trace|test|console|actuator|metrics|health)(?:\.php)?(?:/|$|\?)",
        "attack_type": AttackType.SECURITY_MISCONFIGURATION,
        "owasp": OWASPCategory.A05_SECURITY_MISCONFIGURATION,
        "severity": Severity.MEDIUM,
        "targets": ["path"],
    },
    {
        "id": "A05-004",
        "name": "Git Repository Access",
        "pattern": r"(?:^|/)\.git(?:/(?:config|HEAD|index|objects|refs|logs|hooks))?(?:/|$)",
        "attack_type": AttackType.SECURITY_MISCONFIGURATION,
        "owasp": OWASPCategory.A05_SECURITY_MISCONFIGURATION,
        "severity": Severity.CRITICAL,
        "targets": ["path"],
    },
    
    # =========================================================================
    # A06:2021 - Vulnerable and Outdated Components
    # =========================================================================
    {
        "id": "A06-001",
        "name": "Known Vulnerability Scanner",
        "pattern": r"(?i)(?:sqlmap|nikto|nmap|masscan|zgrab|nessus|openvas|acunetix|burp|owasp|zap|w3af|wpscan|joomscan|dirbuster|gobuster|ffuf|nuclei)",
        "attack_type": AttackType.BAD_USER_AGENT,
        "owasp": OWASPCategory.A06_VULNERABLE_COMPONENTS,
        "severity": Severity.HIGH,
        "targets": ["headers"],
    },
    {
        "id": "A06-002",
        "name": "Exploit Signatures - Log4j",
        "pattern": r"(?i)(?:\$\{jndi:|:\$\{lower:|:\$\{upper:|:\$\{env:|:\$\{sys:|:\$\{java:|:\$\{base64:)",
        "attack_type": AttackType.COMMAND_INJECTION,
        "owasp": OWASPCategory.A06_VULNERABLE_COMPONENTS,
        "severity": Severity.CRITICAL,
        "targets": ["query", "body", "headers"],
    },
    
    # =========================================================================
    # A08:2021 - Software and Data Integrity Failures
    # =========================================================================
    {
        "id": "A08-001",
        "name": "JWT Algorithm None Attack",
        "pattern": r'(?i)(?:"alg"\s*:\s*"none"|"alg"\s*:\s*"None"|"alg"\s*:\s*"NONE"|"alg"\s*:\s*"nOnE")',
        "attack_type": AttackType.JWT_ATTACK,
        "owasp": OWASPCategory.A08_SOFTWARE_INTEGRITY,
        "severity": Severity.CRITICAL,
        "targets": ["headers", "body"],
    },
    {
        "id": "A08-002",
        "name": "JWT Key Confusion",
        "pattern": r'(?i)(?:"alg"\s*:\s*"HS256"[^}]*"kty"\s*:\s*"RSA"|"alg"\s*:\s*"RS256"[^}]*"k"\s*:)',
        "attack_type": AttackType.JWT_ATTACK,
        "owasp": OWASPCategory.A08_SOFTWARE_INTEGRITY,
        "severity": Severity.HIGH,
        "targets": ["headers", "body"],
    },
    
    # =========================================================================
    # A10:2021 - Server-Side Request Forgery (SSRF)
    # =========================================================================
    {
        "id": "A10-001",
        "name": "SSRF - Localhost",
        "pattern": r"(?i)(?:localhost|127\.0\.0\.1|0\.0\.0\.0|::1|\[::1\]|0177\.0\.0\.1|2130706433|017700000001)",
        "attack_type": AttackType.SSRF,
        "owasp": OWASPCategory.A10_SSRF,
        "severity": Severity.HIGH,
        "targets": ["query", "body"],
    },
    {
        "id": "A10-002",
        "name": "SSRF - Internal Networks",
        "pattern": r"(?:(?:10|192\.168|172\.(?:1[6-9]|2[0-9]|3[0-1]))\.[\d.]+|169\.254\.169\.254|metadata\.google\.internal)",
        "attack_type": AttackType.SSRF,
        "owasp": OWASPCategory.A10_SSRF,
        "severity": Severity.HIGH,
        "targets": ["query", "body"],
    },
    {
        "id": "A10-003",
        "name": "SSRF - Cloud Metadata",
        "pattern": r"(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254)",
        "attack_type": AttackType.SSRF,
        "owasp": OWASPCategory.A10_SSRF,
        "severity": Severity.CRITICAL,
        "targets": ["query", "body"],
    },
    {
        "id": "A10-004",
        "name": "SSRF - Dangerous Protocols",
        "pattern": r"(?i)(?:file://|gopher://|dict://|ldap://|tftp://|jar://|netdoc://)",
        "attack_type": AttackType.SSRF,
        "owasp": OWASPCategory.A10_SSRF,
        "severity": Severity.CRITICAL,
        "targets": ["query", "body"],
    },
    
    # =========================================================================
    # File Inclusion (LFI/RFI)
    # =========================================================================
    {
        "id": "FI-001",
        "name": "PHP File Inclusion - Wrappers",
        "pattern": r"(?i)(?:php://(?:input|filter|data|stdin|fd)|expect://|zip://|phar://|rar://)",
        "attack_type": AttackType.FILE_INCLUSION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.CRITICAL,
        "targets": ["query", "body"],
    },
    {
        "id": "FI-002",
        "name": "Remote File Inclusion",
        "pattern": r"(?i)(?:https?://|ftp://)[^\s]+\.(?:php|asp|aspx|jsp|cgi|pl|py|rb|sh)",
        "attack_type": AttackType.FILE_INCLUSION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.HIGH,
        "targets": ["query", "body"],
    },
    {
        "id": "FI-003",
        "name": "Data URI Inclusion",
        "pattern": r"(?i)data:(?:text/html|application/x-httpd-php|application/x-php)[,;]",
        "attack_type": AttackType.FILE_INCLUSION,
        "owasp": OWASPCategory.A03_INJECTION,
        "severity": Severity.HIGH,
        "targets": ["query", "body"],
    },
    
    # =========================================================================
    # Session Security
    # =========================================================================
    {
        "id": "SESSION-001",
        "name": "Session Fixation - ID in URL",
        "pattern": r"(?i)(?:PHPSESSID|JSESSIONID|ASPSESSIONID|sessionid|session_id|sid)\s*=",
        "attack_type": AttackType.SESSION_FIXATION,
        "owasp": OWASPCategory.A07_AUTH_FAILURES,
        "severity": Severity.MEDIUM,
        "targets": ["query"],
    },
]

# Compile regex patterns for performance
COMPILED_RULES: list[tuple[dict, re.Pattern]] = []
for rule in DETECTION_RULES:
    try:
        pattern = re.compile(rule["pattern"], re.IGNORECASE | re.MULTILINE)
        COMPILED_RULES.append((rule, pattern))
    except re.error as e:
        logger.error(f"Invalid regex in rule {rule['id']}: {e}")


class DetectionEngine:
    """
    Core WAF detection engine combining rule-based and ML detection.
    
    Features:
    - 40+ regex rules covering OWASP Top 10
    - ML anomaly detection with Isolation Forest
    - ML classification with Logistic Regression
    - Ensemble decision making
    - Feature extraction for ML
    """
    
    def __init__(self, settings: Settings):
        """
        Initialize detection engine.
        
        Args:
            settings: Application settings
        """
        self.settings = settings
        self.ml_model = None
        self.lr_model = None
        self.scaler = None
        self._load_ml_models()
    
    def _load_ml_models(self) -> None:
        """Load ML models from disk if available."""
        try:
            import joblib
            self.ml_model = joblib.load(self.settings.ml_model_path)
            self.scaler = joblib.load(self.settings.ml_scaler_path)
            self.lr_model = joblib.load(self.settings.ml_lr_model_path)
            logger.info("ML models loaded successfully")
        except FileNotFoundError:
            logger.warning("ML models not found - running without ML detection")
        except Exception as e:
            logger.error(f"Error loading ML models: {e}")
    
    async def detect(self, request: NormalisedRequest) -> DetectionResult:
        """
        Run full detection pipeline on a request.
        
        Args:
            request: Normalised request data
            
        Returns:
            DetectionResult with all findings
        """
        # Run rule-based detection
        rule_matches = await self._detect_rules(request)
        
        # Run ML detection
        ml_result = await self._detect_ml(request)
        
        # Combine results
        is_attack = bool(rule_matches) or ml_result["flagged"]
        
        # Collect attack types and categories
        attack_types = list(set(m["attack_type"] for m in rule_matches))
        owasp_categories = list(set(m["owasp"] for m in rule_matches))
        matched_rules = [m["id"] for m in rule_matches]
        matched_patterns = [m["name"] for m in rule_matches]
        
        # Determine severity (highest from any match)
        severity = Severity.LOW
        if rule_matches:
            severity_order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
            severity = max(
                (m["severity"] for m in rule_matches),
                key=lambda s: severity_order.index(s)
            )
        
        # ML can elevate severity
        if ml_result["flagged"] and ml_result["attack_probability"] > 0.9:
            if severity == Severity.LOW:
                severity = Severity.MEDIUM
            elif severity == Severity.MEDIUM:
                severity = Severity.HIGH
        
        return DetectionResult(
            is_attack=is_attack,
            action=WAFAction.BLOCK if is_attack else WAFAction.ALLOW,
            attack_types=attack_types,
            owasp_categories=owasp_categories,
            severity=severity,
            matched_rules=matched_rules,
            matched_patterns=matched_patterns,
            ml_anomaly_score=ml_result["anomaly_score"],
            ml_attack_probability=ml_result["attack_probability"],
            ml_flagged=ml_result["flagged"],
            detection_source="rule_engine" if rule_matches else ("ml_model" if ml_result["flagged"] else ""),
        )
    
    async def _detect_rules(self, request: NormalisedRequest) -> list[dict]:
        """
        Run rule-based detection.
        
        Args:
            request: Normalised request data
            
        Returns:
            List of matched rules
        """
        matches = []
        
        # Prepare text to check for each target
        targets = {
            "path": request.path_normalised,
            "query": request.query_normalised,
            "body": request.body_normalised,
            "headers": " ".join(f"{k}: {v}" for k, v in request.headers.items()),
        }
        
        for rule, pattern in COMPILED_RULES:
            for target_name in rule.get("targets", ["path", "query", "body"]):
                text = targets.get(target_name, "")
                if text and pattern.search(text):
                    matches.append({
                        "id": rule["id"],
                        "name": rule["name"],
                        "attack_type": rule["attack_type"],
                        "owasp": rule["owasp"],
                        "severity": rule["severity"],
                        "target": target_name,
                    })
                    break  # One match per rule is enough
        
        return matches
    
    async def _detect_ml(self, request: NormalisedRequest) -> dict:
        """
        Run ML-based anomaly detection.
        
        Args:
            request: Normalised request data
            
        Returns:
            Dict with ML detection results
        """
        result = {
            "anomaly_score": None,
            "attack_probability": None,
            "flagged": False,
        }
        
        if not self.ml_model or not self.scaler:
            return result
        
        try:
            # Extract features
            features = self._extract_features(request)
            feature_array = np.array([features.to_array()])
            
            # Scale features
            scaled = self.scaler.transform(feature_array)
            
            # Isolation Forest prediction (-1 = anomaly, 1 = normal)
            if_prediction = self.ml_model.predict(scaled)[0]
            if_score = self.ml_model.decision_function(scaled)[0]
            result["anomaly_score"] = float(if_score)
            
            # Logistic Regression probability
            if self.lr_model:
                lr_proba = self.lr_model.predict_proba(scaled)[0][1]
                result["attack_probability"] = float(lr_proba)
            
            # Ensemble decision: flag if IF detects anomaly OR LR > 0.7
            if if_prediction == -1 or (result["attack_probability"] and result["attack_probability"] > 0.7):
                result["flagged"] = True
                
        except Exception as e:
            logger.error(f"ML detection error: {e}")
        
        return result
    
    def _extract_features(self, request: NormalisedRequest) -> MLFeatureVector:
        """
        Extract feature vector from request for ML model.
        
        15 features as specified in Module 3:
        1. total_payload_length
        2. url_length
        3. body_length
        4. special_char_count
        5. shannon_entropy
        6. http_verb_encoded
        7. url_path_depth
        8. num_query_params
        9. num_unique_chars
        10. digit_ratio
        11. uppercase_ratio
        12. body_url_length_ratio
        13. content_type_encoded
        14. request_hour
        15. non_printable_ratio
        
        Args:
            request: Normalised request data
            
        Returns:
            MLFeatureVector with all features
        """
        payload = request.payload_normalised
        path = request.path
        body = request.body_text
        
        # Calculate features
        total_length = len(payload)
        url_length = len(path) + len(request.query_string)
        body_length = len(body)
        
        # Special characters
        special_chars = set('<>\'"`;=(){}[]|&$')
        special_count = sum(1 for c in payload if c in special_chars)
        
        # Shannon entropy
        entropy = self._calculate_entropy(payload)
        
        # HTTP method encoding
        method_map = {"GET": 0, "POST": 1, "PUT": 2, "DELETE": 3, "PATCH": 4, "HEAD": 5, "OPTIONS": 6}
        http_verb = method_map.get(request.method.upper(), 7)
        
        # URL path depth
        path_depth = request.path.count('/')
        
        # Query params count
        num_params = len(request.query_params)
        
        # Unique characters
        unique_chars = len(set(payload))
        
        # Digit ratio
        digit_count = sum(1 for c in payload if c.isdigit())
        digit_ratio = digit_count / max(len(payload), 1)
        
        # Uppercase ratio
        upper_count = sum(1 for c in payload if c.isupper())
        upper_ratio = upper_count / max(len(payload), 1)
        
        # Body to URL ratio
        body_url_ratio = body_length / max(url_length, 1)
        
        # Content-type encoding
        ct = request.content_type.lower()
        ct_map = {
            "application/json": 0,
            "application/x-www-form-urlencoded": 1,
            "multipart/form-data": 2,
            "text/plain": 3,
            "text/html": 4,
            "application/xml": 5,
        }
        ct_encoded = next((v for k, v in ct_map.items() if k in ct), 6)
        
        # Request hour
        request_hour = request.timestamp.hour
        
        # Non-printable ratio
        non_printable = sum(1 for c in payload if not c.isprintable() and not c.isspace())
        non_printable_ratio = non_printable / max(len(payload), 1)
        
        return MLFeatureVector(
            total_payload_length=total_length,
            url_length=url_length,
            body_length=body_length,
            special_char_count=special_count,
            shannon_entropy=entropy,
            http_verb_encoded=http_verb,
            url_path_depth=path_depth,
            num_query_params=num_params,
            num_unique_chars=unique_chars,
            digit_ratio=digit_ratio,
            uppercase_ratio=upper_ratio,
            body_url_length_ratio=body_url_ratio,
            content_type_encoded=ct_encoded,
            request_hour=request_hour,
            non_printable_ratio=non_printable_ratio,
        )
    
    @staticmethod
    def _calculate_entropy(text: str) -> float:
        """
        Calculate Shannon entropy of text.
        
        Higher entropy often indicates encoded/obfuscated content.
        
        Args:
            text: Input text
            
        Returns:
            Shannon entropy value
        """
        if not text:
            return 0.0
        
        # Count character frequencies
        freq = Counter(text)
        length = len(text)
        
        # Calculate entropy
        entropy = 0.0
        for count in freq.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log2(p)
        
        return entropy
