"""
SentinelAI Configuration Module

Centralized configuration management using pydantic-settings.
All environment variables are validated and typed at startup.
"""

from functools import lru_cache
from typing import Optional

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables.
    
    All sensitive values should be set via environment variables
    or a .env file in production.
    """
    
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )
    
    # Application
    app_name: str = "SentinelAI"
    app_version: str = "1.0.0"
    debug: bool = Field(default=False, description="Enable debug mode")
    environment: str = Field(default="production", description="Environment name")
    
    # Server
    host: str = Field(default="0.0.0.0", description="Server host")
    port: int = Field(default=8000, description="Server port")
    workers: int = Field(default=4, description="Number of worker processes")
    
    # Database
    database_url: str = Field(
        default="postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinelai",
        description="PostgreSQL connection URL"
    )
    db_pool_size: int = Field(default=20, description="Database connection pool size")
    db_max_overflow: int = Field(default=10, description="Max overflow connections")
    
    # Redis
    redis_url: str = Field(
        default="redis://localhost:6379/0",
        description="Redis connection URL"
    )
    redis_password: Optional[str] = Field(default=None, description="Redis password")
    
    # WAF Settings
    waf_mode: str = Field(
        default="BLOCK",
        description="WAF mode: BLOCK, MONITOR, or CHALLENGE"
    )
    waf_latency_budget_ms: int = Field(
        default=5,
        description="Maximum WAF processing time in milliseconds"
    )
    max_payload_size: int = Field(
        default=10 * 1024 * 1024,  # 10 MB
        description="Maximum request payload size in bytes"
    )
    
    # Rate Limiting
    rate_limit_requests: int = Field(default=100, description="Requests per minute")
    rate_limit_window: int = Field(default=60, description="Rate limit window in seconds")
    
    # IP Blocking
    temp_block_duration: int = Field(default=3600, description="Temporary block duration (seconds)")
    medium_block_duration: int = Field(default=3600, description="Medium block duration (seconds)")
    long_block_duration: int = Field(default=86400, description="Long block duration (seconds)")
    strike_threshold_temp: int = Field(default=3, description="Strikes for temporary block")
    strike_threshold_permanent: int = Field(default=10, description="Strikes for permanent block")
    strike_window: int = Field(default=600, description="Strike counting window (seconds)")
    
    # GeoIP
    geoip_provider: str = Field(
        default="ip-api",
        description="GeoIP provider: ip-api or maxmind"
    )
    maxmind_db_path: Optional[str] = Field(
        default=None,
        description="Path to MaxMind GeoLite2 database"
    )
    
    # Threat Intelligence
    abuseipdb_api_key: Optional[str] = Field(
        default=None,
        description="AbuseIPDB API key"
    )
    virustotal_api_key: Optional[str] = Field(
        default=None,
        description="VirusTotal API key"
    )
    threat_intel_cache_ttl: int = Field(
        default=86400,
        description="Threat intelligence cache TTL (seconds)"
    )
    
    # LLM Integration
    llm_provider: str = Field(
        default="groq",
        description="LLM provider: groq or anthropic"
    )
    groq_api_key: Optional[str] = Field(default=None, description="Groq API key")
    anthropic_api_key: Optional[str] = Field(default=None, description="Anthropic API key")
    llm_model: str = Field(
        default="llama-3.1-70b-versatile",
        description="LLM model name"
    )
    
    # Alerting
    telegram_bot_token: Optional[str] = Field(
        default=None,
        description="Telegram bot token"
    )
    telegram_chat_id: Optional[str] = Field(
        default=None,
        description="Telegram chat ID for alerts"
    )
    smtp_host: Optional[str] = Field(default=None, description="SMTP server host")
    smtp_port: int = Field(default=587, description="SMTP server port")
    smtp_username: Optional[str] = Field(default=None, description="SMTP username")
    smtp_password: Optional[str] = Field(default=None, description="SMTP password")
    smtp_from_email: Optional[str] = Field(default=None, description="SMTP from email")
    alert_email_recipients: str = Field(
        default="",
        description="Comma-separated alert email recipients"
    )
    slack_webhook_url: Optional[str] = Field(
        default=None,
        description="Slack webhook URL"
    )
    
    # Alert Rate Limiting
    alert_rate_limit_per_ip: int = Field(
        default=900,  # 15 minutes
        description="Minimum seconds between alerts for same IP"
    )
    alert_rate_limit_total: int = Field(
        default=20,
        description="Maximum alerts per hour"
    )
    
    # ML Model
    ml_model_path: str = Field(
        default="ml_model/model.joblib",
        description="Path to trained ML model"
    )
    ml_scaler_path: str = Field(
        default="ml_model/scaler.joblib",
        description="Path to fitted scaler"
    )
    ml_lr_model_path: str = Field(
        default="ml_model/lr_model.joblib",
        description="Path to logistic regression model"
    )
    ml_anomaly_threshold: float = Field(
        default=-0.5,
        description="Isolation Forest anomaly threshold"
    )
    
    # Logging
    log_level: str = Field(default="INFO", description="Logging level")
    log_retention_days: int = Field(
        default=90,
        description="Log retention period in days"
    )
    
    # Security Headers
    csp_policy: str = Field(
        default="default-src 'self'",
        description="Content Security Policy"
    )
    hsts_max_age: int = Field(
        default=31536000,
        description="HSTS max-age in seconds"
    )
    
    # CORS
    cors_origins: str = Field(
        default="http://localhost:3000",
        description="Comma-separated CORS origins"
    )
    
    # Backend App (to proxy to)
    backend_app_url: str = Field(
        default="http://localhost:8080",
        description="Backend application URL to proxy requests to"
    )
    
    @field_validator("waf_mode")
    @classmethod
    def validate_waf_mode(cls, v: str) -> str:
        """Validate WAF mode is one of allowed values."""
        allowed = {"BLOCK", "MONITOR", "CHALLENGE"}
        if v.upper() not in allowed:
            raise ValueError(f"WAF mode must be one of: {allowed}")
        return v.upper()
    
    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        """Validate log level is valid."""
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if v.upper() not in allowed:
            raise ValueError(f"Log level must be one of: {allowed}")
        return v.upper()
    
    @property
    def cors_origins_list(self) -> list[str]:
        """Parse CORS origins into a list."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]
    
    @property
    def alert_recipients_list(self) -> list[str]:
        """Parse alert email recipients into a list."""
        return [email.strip() for email in self.alert_email_recipients.split(",") if email.strip()]


@lru_cache
def get_settings() -> Settings:
    """
    Get cached application settings.
    
    Settings are loaded once and cached for performance.
    """
    return Settings()
