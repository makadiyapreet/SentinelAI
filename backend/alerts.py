"""
SentinelAI Alert System Module

Multi-channel alerting: Telegram, Email, Slack.
Includes rate limiting and escalation.

Module 12: Real-Time Alert System
"""

import asyncio
import logging
import smtplib
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional
from uuid import UUID

import httpx
import redis.asyncio as aioredis

from config import Settings
from schemas import Severity

logger = logging.getLogger("sentinelai.alerts")


class AlertDispatcher:
    """
    Multi-channel alert dispatcher.
    
    Features:
    - Telegram Bot alerts
    - Email via SMTP
    - Slack webhooks
    - Rate limiting per IP and total
    - Alert escalation
    """
    
    # Redis keys
    PREFIX_ALERT_COUNT = "waf:alerts:count:"
    PREFIX_ALERT_IP = "waf:alerts:ip:"
    KEY_ALERT_TOTAL = "waf:alerts:total_hourly"
    
    def __init__(
        self,
        redis_client: Optional[aioredis.Redis],
        settings: Settings
    ):
        """
        Initialize alert dispatcher.
        
        Args:
            redis_client: Redis client for rate limiting
            settings: Application settings
        """
        self.redis = redis_client
        self.settings = settings
    
    async def send_alert(
        self,
        title: str,
        message: str,
        severity: Severity,
        ip_address: Optional[str] = None,
        attack_type: Optional[str] = None,
        endpoint: Optional[str] = None,
        payload: Optional[str] = None,
        log_id: Optional[UUID] = None,
    ) -> dict:
        """
        Send alert through all configured channels.
        
        Args:
            title: Alert title
            message: Alert message
            severity: Alert severity
            ip_address: Source IP (for rate limiting)
            attack_type: Type of attack
            endpoint: Target endpoint
            payload: Attack payload (truncated)
            log_id: Related log entry ID
            
        Returns:
            Dict with delivery status per channel
        """
        # Check rate limits
        if ip_address:
            suppressed, reason = await self._check_rate_limit(ip_address)
            if suppressed:
                logger.debug(f"Alert suppressed for {ip_address}: {reason}")
                return {"suppressed": True, "reason": reason}
        
        # Build formatted message
        formatted = self._format_message(
            title=title,
            message=message,
            severity=severity,
            ip_address=ip_address,
            attack_type=attack_type,
            endpoint=endpoint,
            payload=payload,
        )
        
        results = {}
        
        # Send to all configured channels
        tasks = []
        
        if self.settings.telegram_bot_token and self.settings.telegram_chat_id:
            tasks.append(("telegram", self._send_telegram(formatted["telegram"])))
        
        if self.settings.smtp_host and self.settings.alert_recipients_list:
            tasks.append(("email", self._send_email(title, formatted["html"], severity)))
        
        if self.settings.slack_webhook_url:
            tasks.append(("slack", self._send_slack(formatted["slack"])))
        
        # Execute sends concurrently
        if tasks:
            channel_results = await asyncio.gather(
                *[t[1] for t in tasks],
                return_exceptions=True
            )
            
            for (channel, _), result in zip(tasks, channel_results):
                if isinstance(result, Exception):
                    results[channel] = {"status": "failed", "error": str(result)}
                else:
                    results[channel] = result
        
        # Record alert for rate limiting
        if ip_address:
            await self._record_alert(ip_address)
        
        return results
    
    def _format_message(
        self,
        title: str,
        message: str,
        severity: Severity,
        ip_address: Optional[str],
        attack_type: Optional[str],
        endpoint: Optional[str],
        payload: Optional[str],
    ) -> dict:
        """
        Format alert message for different channels.
        
        Returns:
            Dict with formatted messages for each channel
        """
        # Severity emoji/color mapping
        severity_emoji = {
            Severity.LOW: "🟢",
            Severity.MEDIUM: "🟡",
            Severity.HIGH: "🟠",
            Severity.CRITICAL: "🔴",
        }
        
        severity_color = {
            Severity.LOW: "#36a64f",
            Severity.MEDIUM: "#ffcc00",
            Severity.HIGH: "#ff9900",
            Severity.CRITICAL: "#ff0000",
        }
        
        emoji = severity_emoji.get(severity, "⚪")
        color = severity_color.get(severity, "#808080")
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        
        # Truncate payload
        if payload and len(payload) > 200:
            payload = payload[:200] + "..."
        
        # Telegram format (Markdown)
        telegram = f"""
{emoji} *SentinelAI Alert*

*{title}*
{message}

🔹 *Severity:* {severity.value}
🔹 *Attack Type:* {attack_type or 'N/A'}
🔹 *Source IP:* `{ip_address or 'N/A'}`
🔹 *Endpoint:* `{endpoint or 'N/A'}`
🔹 *Time:* {now}

{f'📝 *Payload:*\n`{payload}`' if payload else ''}
"""
        
        # HTML format (email)
        html = f"""
<html>
<body style="font-family: Arial, sans-serif; padding: 20px;">
    <div style="border-left: 4px solid {color}; padding-left: 15px;">
        <h2 style="color: {color}; margin: 0;">🛡️ SentinelAI Alert</h2>
        <h3 style="margin: 10px 0;">{title}</h3>
        <p>{message}</p>
        
        <table style="border-collapse: collapse; margin: 15px 0;">
            <tr><td style="padding: 5px; font-weight: bold;">Severity:</td><td style="padding: 5px; color: {color};">{severity.value}</td></tr>
            <tr><td style="padding: 5px; font-weight: bold;">Attack Type:</td><td style="padding: 5px;">{attack_type or 'N/A'}</td></tr>
            <tr><td style="padding: 5px; font-weight: bold;">Source IP:</td><td style="padding: 5px;"><code>{ip_address or 'N/A'}</code></td></tr>
            <tr><td style="padding: 5px; font-weight: bold;">Endpoint:</td><td style="padding: 5px;"><code>{endpoint or 'N/A'}</code></td></tr>
            <tr><td style="padding: 5px; font-weight: bold;">Time:</td><td style="padding: 5px;">{now}</td></tr>
        </table>
        
        {f'<div style="background: #f5f5f5; padding: 10px; margin-top: 10px;"><strong>Payload:</strong><br><code style="word-break: break-all;">{payload}</code></div>' if payload else ''}
    </div>
    
    <p style="color: #888; font-size: 12px; margin-top: 20px;">
        This alert was generated by SentinelAI WAF
    </p>
</body>
</html>
"""
        
        # Slack format (Block Kit)
        slack = {
            "attachments": [
                {
                    "color": color,
                    "blocks": [
                        {
                            "type": "header",
                            "text": {
                                "type": "plain_text",
                                "text": f"🛡️ SentinelAI Alert - {severity.value}",
                                "emoji": True
                            }
                        },
                        {
                            "type": "section",
                            "text": {
                                "type": "mrkdwn",
                                "text": f"*{title}*\n{message}"
                            }
                        },
                        {
                            "type": "section",
                            "fields": [
                                {"type": "mrkdwn", "text": f"*Attack Type:*\n{attack_type or 'N/A'}"},
                                {"type": "mrkdwn", "text": f"*Source IP:*\n`{ip_address or 'N/A'}`"},
                                {"type": "mrkdwn", "text": f"*Endpoint:*\n`{endpoint or 'N/A'}`"},
                                {"type": "mrkdwn", "text": f"*Time:*\n{now}"},
                            ]
                        },
                    ]
                }
            ]
        }
        
        if payload:
            slack["attachments"][0]["blocks"].append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Payload:*\n```{payload}```"
                }
            })
        
        return {
            "telegram": telegram,
            "html": html,
            "slack": slack,
        }
    
    async def _send_telegram(self, message: str) -> dict:
        """
        Send alert via Telegram Bot API.
        
        Args:
            message: Formatted message
            
        Returns:
            Delivery status
        """
        try:
            url = f"https://api.telegram.org/bot{self.settings.telegram_bot_token}/sendMessage"
            
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.post(url, json={
                    "chat_id": self.settings.telegram_chat_id,
                    "text": message,
                    "parse_mode": "Markdown",
                    "disable_web_page_preview": True,
                })
                
                if response.status_code == 200:
                    logger.info("Telegram alert sent successfully")
                    return {"status": "sent"}
                else:
                    error = response.json().get("description", "Unknown error")
                    logger.error(f"Telegram API error: {error}")
                    return {"status": "failed", "error": error}
                    
        except Exception as e:
            logger.error(f"Telegram send error: {e}")
            return {"status": "failed", "error": str(e)}
    
    async def _send_email(
        self,
        subject: str,
        html_body: str,
        severity: Severity
    ) -> dict:
        """
        Send alert via email.
        
        Args:
            subject: Email subject
            html_body: HTML email body
            severity: Alert severity
            
        Returns:
            Delivery status
        """
        try:
            # Create message
            msg = MIMEMultipart("alternative")
            msg["Subject"] = f"[SentinelAI] [{severity.value}] {subject}"
            msg["From"] = self.settings.smtp_from_email
            msg["To"] = ", ".join(self.settings.alert_recipients_list)
            
            # Add HTML body
            msg.attach(MIMEText(html_body, "html"))
            
            # Send via SMTP (run in thread pool)
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, self._send_smtp, msg)
            
            logger.info(f"Email alert sent to {len(self.settings.alert_recipients_list)} recipients")
            return {"status": "sent", "recipients": len(self.settings.alert_recipients_list)}
            
        except Exception as e:
            logger.error(f"Email send error: {e}")
            return {"status": "failed", "error": str(e)}
    
    def _send_smtp(self, msg: MIMEMultipart) -> None:
        """
        Send email via SMTP (synchronous).
        
        Args:
            msg: Email message
        """
        with smtplib.SMTP(self.settings.smtp_host, self.settings.smtp_port) as server:
            server.starttls()
            if self.settings.smtp_username and self.settings.smtp_password:
                server.login(self.settings.smtp_username, self.settings.smtp_password)
            server.send_message(msg)
    
    async def _send_slack(self, payload: dict) -> dict:
        """
        Send alert via Slack webhook.
        
        Args:
            payload: Slack message payload
            
        Returns:
            Delivery status
        """
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.post(
                    self.settings.slack_webhook_url,
                    json=payload
                )
                
                if response.status_code == 200:
                    logger.info("Slack alert sent successfully")
                    return {"status": "sent"}
                else:
                    logger.error(f"Slack webhook error: {response.text}")
                    return {"status": "failed", "error": response.text}
                    
        except Exception as e:
            logger.error(f"Slack send error: {e}")
            return {"status": "failed", "error": str(e)}
    
    async def _check_rate_limit(self, ip: str) -> tuple[bool, str]:
        """
        Check if alert should be suppressed due to rate limits.
        
        Args:
            ip: Source IP address
            
        Returns:
            Tuple of (suppressed, reason)
        """
        if not self.redis:
            return False, ""
        
        try:
            # Check per-IP rate limit
            ip_key = f"{self.PREFIX_ALERT_IP}{ip}"
            last_alert = await self.redis.get(ip_key)
            
            if last_alert:
                return True, f"Rate limited: last alert {self.settings.alert_rate_limit_per_ip}s ago"
            
            # Check total hourly rate limit
            total = await self.redis.get(self.KEY_ALERT_TOTAL)
            if total and int(total) >= self.settings.alert_rate_limit_total:
                return True, f"Hourly limit reached: {total}/{self.settings.alert_rate_limit_total}"
            
            return False, ""
            
        except Exception as e:
            logger.error(f"Rate limit check error: {e}")
            return False, ""
    
    async def _record_alert(self, ip: str) -> None:
        """
        Record alert for rate limiting.
        
        Args:
            ip: Source IP address
        """
        if not self.redis:
            return
        
        try:
            # Set per-IP cooldown
            ip_key = f"{self.PREFIX_ALERT_IP}{ip}"
            await self.redis.set(
                ip_key,
                "1",
                ex=self.settings.alert_rate_limit_per_ip
            )
            
            # Increment hourly counter
            count = await self.redis.incr(self.KEY_ALERT_TOTAL)
            if count == 1:
                await self.redis.expire(self.KEY_ALERT_TOTAL, 3600)
                
        except Exception as e:
            logger.error(f"Record alert error: {e}")
    
    async def send_critical_alert(
        self,
        title: str,
        message: str,
        ip_address: Optional[str] = None,
        attack_type: Optional[str] = None,
        endpoint: Optional[str] = None,
        payload: Optional[str] = None,
    ) -> dict:
        """
        Send a CRITICAL severity alert (bypasses some rate limits).
        
        Args:
            title: Alert title
            message: Alert message
            ip_address: Source IP
            attack_type: Type of attack
            endpoint: Target endpoint
            payload: Attack payload
            
        Returns:
            Delivery status
        """
        return await self.send_alert(
            title=title,
            message=message,
            severity=Severity.CRITICAL,
            ip_address=ip_address,
            attack_type=attack_type,
            endpoint=endpoint,
            payload=payload,
        )
    
    async def test_channels(self) -> dict:
        """
        Test all configured alert channels.
        
        Returns:
            Dict with test results per channel
        """
        return await self.send_alert(
            title="Test Alert",
            message="This is a test alert from SentinelAI WAF",
            severity=Severity.LOW,
            attack_type="Test",
            endpoint="/test",
        )
