"""
SentinelAI Detection Engine Tests

Comprehensive test suite for WAF rule detection.
"""

import json
import pytest
import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'backend'))

from detector import DetectionEngine, DETECTION_RULES, _detect_rules
from schemas import NormalisedRequest, AttackType, Severity


# Load attack payloads
PAYLOADS_PATH = os.path.join(os.path.dirname(__file__), 'attack_payloads.json')
with open(PAYLOADS_PATH) as f:
    ATTACK_PAYLOADS = json.load(f)


class TestSQLInjection:
    """Test SQL injection detection."""
    
    @pytest.mark.parametrize("payload", ATTACK_PAYLOADS.get("sql_injection", []))
    def test_sql_injection_in_query(self, payload):
        """SQL injection payloads should be detected in query parameters."""
        result = _detect_rules(
            path="/api/search",
            query=f"q={payload}",
            body="",
            headers={},
        )
        
        assert result is not None, f"Failed to detect SQL injection: {payload}"
        assert result.attack_type == AttackType.SQL_INJECTION
    
    @pytest.mark.parametrize("payload", ATTACK_PAYLOADS.get("sql_injection", []))
    def test_sql_injection_in_body(self, payload):
        """SQL injection payloads should be detected in request body."""
        result = _detect_rules(
            path="/api/login",
            query="",
            body=json.dumps({"username": payload, "password": "test"}),
            headers={"content-type": "application/json"},
        )
        
        assert result is not None, f"Failed to detect SQL injection in body: {payload}"


class TestXSS:
    """Test XSS detection."""
    
    @pytest.mark.parametrize("payload", ATTACK_PAYLOADS.get("xss", []))
    def test_xss_in_query(self, payload):
        """XSS payloads should be detected in query parameters."""
        result = _detect_rules(
            path="/api/search",
            query=f"q={payload}",
            body="",
            headers={},
        )
        
        assert result is not None, f"Failed to detect XSS: {payload}"
        assert result.attack_type == AttackType.XSS


class TestCommandInjection:
    """Test command injection detection."""
    
    @pytest.mark.parametrize("payload", ATTACK_PAYLOADS.get("command_injection", []))
    def test_command_injection(self, payload):
        """Command injection payloads should be detected."""
        result = _detect_rules(
            path="/api/exec",
            query=f"cmd={payload}",
            body="",
            headers={},
        )
        
        assert result is not None, f"Failed to detect command injection: {payload}"
        assert result.attack_type == AttackType.COMMAND_INJECTION


class TestPathTraversal:
    """Test path traversal detection."""
    
    @pytest.mark.parametrize("payload", ATTACK_PAYLOADS.get("path_traversal", []))
    def test_path_traversal_in_path(self, payload):
        """Path traversal payloads should be detected in URL path."""
        result = _detect_rules(
            path=f"/api/files/{payload}",
            query="",
            body="",
            headers={},
        )
        
        assert result is not None, f"Failed to detect path traversal: {payload}"
        assert result.attack_type == AttackType.PATH_TRAVERSAL


class TestSSRF:
    """Test SSRF detection."""
    
    @pytest.mark.parametrize("payload", ATTACK_PAYLOADS.get("ssrf", []))
    def test_ssrf_in_url_param(self, payload):
        """SSRF payloads should be detected in URL parameters."""
        result = _detect_rules(
            path="/api/fetch",
            query=f"url={payload}",
            body="",
            headers={},
        )
        
        assert result is not None, f"Failed to detect SSRF: {payload}"
        assert result.attack_type == AttackType.SSRF


class TestLDAPInjection:
    """Test LDAP injection detection."""
    
    @pytest.mark.parametrize("payload", ATTACK_PAYLOADS.get("ldap_injection", []))
    def test_ldap_injection(self, payload):
        """LDAP injection payloads should be detected."""
        result = _detect_rules(
            path="/api/ldap/search",
            query=f"user={payload}",
            body="",
            headers={},
        )
        
        assert result is not None, f"Failed to detect LDAP injection: {payload}"


class TestNoSQLInjection:
    """Test NoSQL injection detection."""
    
    @pytest.mark.parametrize("payload", ATTACK_PAYLOADS.get("nosql_injection", []))
    def test_nosql_injection(self, payload):
        """NoSQL injection payloads should be detected."""
        result = _detect_rules(
            path="/api/users",
            query="",
            body=payload,
            headers={"content-type": "application/json"},
        )
        
        assert result is not None, f"Failed to detect NoSQL injection: {payload}"


class TestJWTAttacks:
    """Test JWT attack detection."""
    
    @pytest.mark.parametrize("payload", ATTACK_PAYLOADS.get("jwt_attacks", []))
    def test_jwt_attacks(self, payload):
        """JWT attack payloads should be detected."""
        result = _detect_rules(
            path="/api/auth",
            query="",
            body="",
            headers={"authorization": f"Bearer {payload}"},
        )
        
        # JWT attacks might be in header or body
        if result is None:
            result = _detect_rules(
                path="/api/auth",
                query="",
                body=payload,
                headers={},
            )
        
        assert result is not None, f"Failed to detect JWT attack: {payload}"


class TestSecurityMisconfig:
    """Test security misconfiguration detection."""
    
    @pytest.mark.parametrize("path", ATTACK_PAYLOADS.get("security_misconfig", []))
    def test_sensitive_file_access(self, path):
        """Sensitive file access attempts should be detected."""
        result = _detect_rules(
            path=path,
            query="",
            body="",
            headers={},
        )
        
        assert result is not None, f"Failed to detect sensitive file access: {path}"


class TestFalsePositives:
    """Test that normal requests are not flagged as attacks."""
    
    NORMAL_REQUESTS = [
        {"path": "/api/users", "query": "page=1&limit=10", "body": ""},
        {"path": "/api/search", "query": "q=hello+world", "body": ""},
        {"path": "/api/products", "query": "category=electronics", "body": ""},
        {"path": "/api/login", "query": "", "body": '{"username": "john", "password": "test123"}'},
        {"path": "/home", "query": "", "body": ""},
        {"path": "/about", "query": "", "body": ""},
        {"path": "/contact", "query": "ref=homepage", "body": ""},
        {"path": "/api/orders", "query": "status=pending", "body": ""},
        {"path": "/api/profile", "query": "", "body": '{"name": "John Doe", "email": "john@example.com"}'},
        {"path": "/api/upload", "query": "", "body": "filename=document.pdf"},
    ]
    
    @pytest.mark.parametrize("request", NORMAL_REQUESTS)
    def test_normal_requests_not_flagged(self, request):
        """Normal requests should not be flagged as attacks."""
        result = _detect_rules(
            path=request["path"],
            query=request["query"],
            body=request["body"],
            headers={"content-type": "application/json"},
        )
        
        # Normal requests should return None (no attack detected)
        assert result is None, f"False positive on normal request: {request}"


class TestOWASPCoverage:
    """Test OWASP Top 10 coverage."""
    
    def test_all_owasp_categories_have_rules(self):
        """Verify all OWASP Top 10 categories have detection rules."""
        from schemas import OWASPCategory
        
        owasp_categories_in_rules = set()
        for rule in DETECTION_RULES:
            owasp_categories_in_rules.add(rule["owasp"])
        
        # A03 Injection is the main one, but we should have coverage for most
        expected_coverage = {
            OWASPCategory.A01_BROKEN_ACCESS_CONTROL,
            OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES,
            OWASPCategory.A03_INJECTION,
            OWASPCategory.A05_SECURITY_MISCONFIGURATION,
            OWASPCategory.A08_SOFTWARE_INTEGRITY,
            OWASPCategory.A10_SSRF,
        }
        
        for category in expected_coverage:
            assert category in owasp_categories_in_rules, \
                f"Missing rules for OWASP category: {category}"


class TestDetectionEngine:
    """Test the full detection engine."""
    
    def test_engine_initialization(self):
        """Detection engine should initialize correctly."""
        engine = DetectionEngine()
        assert engine is not None
    
    def test_engine_detects_sql_injection(self):
        """Engine should detect SQL injection."""
        engine = DetectionEngine()
        
        request = NormalisedRequest(
            method="POST",
            path="/api/login",
            query_string="",
            query_params={},
            headers={},
            body='{"username": "\' OR 1=1--", "password": "test"}',
            client_ip="192.168.1.1",
            timestamp="2024-01-01T00:00:00Z",
            content_type="application/json",
        )
        
        result = engine.detect(request)
        
        assert result is not None
        assert result.is_attack
        assert result.attack_type == AttackType.SQL_INJECTION


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
