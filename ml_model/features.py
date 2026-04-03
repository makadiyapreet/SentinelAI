"""
SentinelAI ML Feature Extraction Module

Feature engineering functions for request analysis.
Reused at both training and inference time.
"""

import math
import re
from collections import Counter
from typing import Optional
from urllib.parse import unquote


def calculate_entropy(text: str) -> float:
    """
    Calculate Shannon entropy of text.
    
    Higher entropy often indicates obfuscated/encoded payloads.
    """
    if not text:
        return 0.0
    
    freq = Counter(text)
    length = len(text)
    entropy = 0.0
    
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    
    return entropy


def count_special_chars(text: str) -> int:
    """Count characters commonly used in attacks."""
    special = set('<>\'"`;=(){}[]|&$\\')
    return sum(1 for c in text if c in special)


def extract_features(request: dict) -> list[float]:
    """
    Extract 15 features from a request for ML scoring.
    
    Features:
    1.  total_payload_length - Full request size
    2.  url_length - Path + query string length  
    3.  body_length - Request body size
    4.  special_char_count - Attack-indicative characters
    5.  shannon_entropy - Randomness measure (high = encoded)
    6.  http_verb_encoded - GET=0, POST=1, PUT=2, etc.
    7.  url_path_depth - Count of / separators
    8.  num_query_params - Number of query parameters
    9.  num_unique_chars - Character diversity
    10. digit_ratio - Proportion of digits
    11. uppercase_ratio - Proportion of uppercase
    12. body_url_length_ratio - Body vs URL size ratio
    13. content_type_encoded - Content-Type category
    14. request_hour - Hour of day (0-23)
    15. non_printable_ratio - Potential binary/encoded content
    
    Args:
        request: Dictionary with path, query, body, method, content_type, hour
        
    Returns:
        List of 15 float features
    """
    path = request.get("path", "")
    query = request.get("query", "")
    body = request.get("body", "")
    method = request.get("method", "GET")
    content_type = request.get("content_type", "")
    hour = request.get("hour", 12)
    
    # Combine for full payload analysis
    payload = f"{path} {query} {body}"
    
    # 1. Total payload length
    total_length = len(payload)
    
    # 2. URL length (path + query)
    url_length = len(path) + len(query)
    
    # 3. Body length
    body_length = len(body)
    
    # 4. Special character count
    special_count = count_special_chars(payload)
    
    # 5. Shannon entropy
    entropy = calculate_entropy(payload)
    
    # 6. HTTP verb encoded
    method_map = {
        "GET": 0, "POST": 1, "PUT": 2, "DELETE": 3, 
        "PATCH": 4, "HEAD": 5, "OPTIONS": 6, "TRACE": 7
    }
    http_verb = method_map.get(method.upper(), 8)
    
    # 7. URL path depth
    path_depth = path.count('/')
    
    # 8. Number of query parameters
    if query:
        num_params = len([p for p in query.split('&') if p])
    else:
        num_params = 0
    
    # 9. Number of unique characters
    unique_chars = len(set(payload))
    
    # 10. Digit ratio
    digit_count = sum(1 for c in payload if c.isdigit())
    digit_ratio = digit_count / max(len(payload), 1)
    
    # 11. Uppercase ratio
    upper_count = sum(1 for c in payload if c.isupper())
    upper_ratio = upper_count / max(len(payload), 1)
    
    # 12. Body to URL length ratio
    body_url_ratio = body_length / max(url_length, 1)
    
    # 13. Content-type encoded
    ct_map = {
        "application/json": 0,
        "application/x-www-form-urlencoded": 1,
        "multipart/form-data": 2,
        "text/plain": 3,
        "text/html": 4,
        "application/xml": 5,
        "text/xml": 5,
    }
    ct_lower = content_type.lower() if content_type else ""
    ct_encoded = next((v for k, v in ct_map.items() if k in ct_lower), 6)
    
    # 14. Request hour
    request_hour = float(hour)
    
    # 15. Non-printable ratio
    non_printable = sum(1 for c in payload if not c.isprintable() and not c.isspace())
    non_printable_ratio = non_printable / max(len(payload), 1)
    
    return [
        float(total_length),
        float(url_length),
        float(body_length),
        float(special_count),
        entropy,
        float(http_verb),
        float(path_depth),
        float(num_params),
        float(unique_chars),
        digit_ratio,
        upper_ratio,
        body_url_ratio,
        float(ct_encoded),
        request_hour,
        non_printable_ratio,
    ]


def extract_features_from_normalized_request(request) -> list[float]:
    """
    Extract features from a NormalisedRequest object.
    
    Args:
        request: NormalisedRequest Pydantic model
        
    Returns:
        List of 15 float features
    """
    from datetime import datetime
    
    # Parse hour from timestamp if available
    hour = 12
    if hasattr(request, 'timestamp') and request.timestamp:
        try:
            if isinstance(request.timestamp, str):
                dt = datetime.fromisoformat(request.timestamp.replace('Z', '+00:00'))
                hour = dt.hour
            elif isinstance(request.timestamp, datetime):
                hour = request.timestamp.hour
        except:
            pass
    
    return extract_features({
        "path": request.path,
        "query": request.query_string or "",
        "body": request.body or "",
        "method": request.method,
        "content_type": request.content_type or "",
        "hour": hour,
    })


# Feature names for model interpretation
FEATURE_NAMES = [
    "total_payload_length",
    "url_length", 
    "body_length",
    "special_char_count",
    "shannon_entropy",
    "http_verb_encoded",
    "url_path_depth",
    "num_query_params",
    "num_unique_chars",
    "digit_ratio",
    "uppercase_ratio",
    "body_url_length_ratio",
    "content_type_encoded",
    "request_hour",
    "non_printable_ratio",
]


def get_feature_importance_desc() -> dict[str, str]:
    """Get descriptions of what each feature measures."""
    return {
        "total_payload_length": "Full request size - very long requests may indicate buffer overflow attempts",
        "url_length": "Path + query size - long URLs may contain injection payloads",
        "body_length": "Request body size - large bodies may indicate data exfiltration",
        "special_char_count": "Attack characters (<>'\"`;=) - high count indicates potential injection",
        "shannon_entropy": "Randomness measure - high entropy suggests encoded/obfuscated payloads",
        "http_verb_encoded": "HTTP method - unusual methods may indicate probing",
        "url_path_depth": "Path depth (/ count) - deep paths may indicate traversal attempts",
        "num_query_params": "Query parameter count - many parameters may indicate fuzzing",
        "num_unique_chars": "Character diversity - attacks often have distinct character patterns",
        "digit_ratio": "Digit proportion - numeric heavy payloads may indicate ID enumeration",
        "uppercase_ratio": "Uppercase proportion - can indicate SQL keywords or encoded content",
        "body_url_length_ratio": "Body vs URL ratio - imbalance may indicate smuggling",
        "content_type_encoded": "Content type category - unusual types may indicate attacks",
        "request_hour": "Time of day - attacks often occur during off-hours",
        "non_printable_ratio": "Binary content ratio - may indicate encoded payloads",
    }
