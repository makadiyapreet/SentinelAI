"""
SentinelAI AI Explanation Engine

LLM-powered attack analysis and chat assistant.
Supports Groq and Anthropic APIs.

Module 11: AI Explanation Engine
"""

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import AsyncGenerator, Optional

import httpx

from config import Settings

logger = logging.getLogger("sentinelai.ai")


# System prompt for attack explanation
EXPLAIN_SYSTEM_PROMPT = """You are a senior cybersecurity engineer and OWASP expert analyzing web application attacks detected by the SentinelAI WAF.

Analyze the provided attack payload and context. Provide your analysis in the following structured format:

## Attack Analysis

### 1. Attack Technique
- **Name:** [Attack technique name]
- **OWASP Top 10 Category:** [Category code and name, e.g., A03:2021-Injection]
- **CWE Reference:** [Relevant CWE ID if applicable]

### 2. Attack Objective
Explain step-by-step what the attacker was attempting to achieve:
1. [Step 1]
2. [Step 2]
3. [Expected outcome if successful]

### 3. Risk Assessment
- **Risk Level:** [LOW/MEDIUM/HIGH/CRITICAL]
- **Business Impact:** [Describe potential impact]
- **Data at Risk:** [What data could be compromised]

### 4. Recommended Fixes
Provide specific code fixes or configuration changes:
```
[Example code or configuration]
```

### 5. Detection Confidence
- **Confidence:** [HIGH/MEDIUM/LOW]
- **False Positive Scenarios:** [Describe scenarios where this could be a false positive]

Be technical, precise, and actionable."""


CHAT_SYSTEM_PROMPT = """You are SentinelAI's security assistant, an expert in web application security, threat analysis, and incident response.

You have access to the WAF's log data and can help security analysts with:
- Analyzing attack patterns and trends
- Explaining detected threats
- Recommending security improvements
- Investigating incidents
- Generating reports

When answering questions:
1. Be concise but thorough
2. Use technical terminology appropriately
3. Provide actionable insights
4. Reference specific log data when available
5. Suggest follow-up actions when relevant

Available data context will be provided with each query."""


class AIExplainer:
    """
    AI-powered attack explanation and chat assistant.
    
    Features:
    - Attack payload analysis
    - OWASP classification
    - Streaming responses
    - Chat assistant for log queries
    """
    
    # API endpoints
    GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
    ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages"
    
    def __init__(self, settings: Settings):
        """
        Initialize AI explainer.
        
        Args:
            settings: Application settings
        """
        self.settings = settings
        self.provider = settings.llm_provider
        self.model = settings.llm_model
    
    async def explain_attack(
        self,
        payload: str,
        attack_type: str,
        endpoint: str,
        http_method: str = "GET",
        headers: Optional[dict] = None,
        context: Optional[str] = None,
        stream: bool = False,
    ) -> str | AsyncGenerator[str, None]:
        """
        Generate AI explanation for an attack.
        
        Args:
            payload: Attack payload (normalised)
            attack_type: Detected attack type
            endpoint: Target endpoint
            http_method: HTTP method
            headers: Request headers (relevant ones)
            context: Additional context
            stream: Whether to stream the response
            
        Returns:
            Explanation string or async generator for streaming
        """
        # Build the prompt
        user_prompt = f"""Analyze this detected attack:

**Attack Type:** {attack_type}
**Endpoint:** {endpoint}
**HTTP Method:** {http_method}

**Payload:**
```
{payload[:2000]}
```

{f"**Relevant Headers:** {json.dumps(headers, indent=2)}" if headers else ""}

{f"**Additional Context:** {context}" if context else ""}

Provide a detailed security analysis."""

        if stream:
            return self._stream_response(EXPLAIN_SYSTEM_PROMPT, user_prompt)
        else:
            return await self._get_response(EXPLAIN_SYSTEM_PROMPT, user_prompt)
    
    async def chat(
        self,
        query: str,
        log_context: Optional[str] = None,
        conversation_history: Optional[list[dict]] = None,
        stream: bool = False,
    ) -> str | AsyncGenerator[str, None]:
        """
        Chat with the AI security assistant.
        
        Args:
            query: User's question
            log_context: Relevant log data
            conversation_history: Previous messages
            stream: Whether to stream the response
            
        Returns:
            Response string or async generator
        """
        # Build context-aware prompt
        user_prompt = query
        
        if log_context:
            user_prompt = f"""**Log Data Context:**
```json
{log_context}
```

**User Query:** {query}"""

        messages = []
        if conversation_history:
            messages.extend(conversation_history[-10:])  # Keep last 10 messages
        
        if stream:
            return self._stream_response(CHAT_SYSTEM_PROMPT, user_prompt, messages)
        else:
            return await self._get_response(CHAT_SYSTEM_PROMPT, user_prompt, messages)
    
    async def generate_executive_summary(
        self,
        stats: dict,
        top_attacks: list[dict],
        date_range: str,
    ) -> str:
        """
        Generate AI-written executive summary for reports.
        
        Args:
            stats: Attack statistics
            top_attacks: Top attack types and counts
            date_range: Report date range
            
        Returns:
            Executive summary text
        """
        prompt = f"""Generate a professional executive summary for a security report.

**Report Period:** {date_range}

**Statistics:**
- Total Attacks Detected: {stats.get('total_attacks', 0)}
- Attacks Blocked: {stats.get('blocked_attacks', 0)}
- Block Rate: {stats.get('block_rate', 0):.1f}%
- Unique Attacking IPs: {stats.get('unique_ips', 0)}

**Top Attack Types:**
{json.dumps(top_attacks, indent=2)}

**Severity Distribution:**
{json.dumps(stats.get('by_severity', {}), indent=2)}

Write a 2-3 paragraph executive summary suitable for C-level executives. Include:
1. Overview of the security posture
2. Key threats and trends
3. Recommendations

Keep it professional, concise, and actionable."""

        return await self._get_response(
            "You are a cybersecurity report writer. Write professional, concise executive summaries.",
            prompt
        )
    
    async def _get_response(
        self,
        system_prompt: str,
        user_prompt: str,
        history: Optional[list[dict]] = None,
    ) -> str:
        """
        Get non-streaming response from LLM.
        
        Args:
            system_prompt: System prompt
            user_prompt: User prompt
            history: Conversation history
            
        Returns:
            Response text
        """
        if self.provider == "groq":
            return await self._call_groq(system_prompt, user_prompt, history)
        elif self.provider == "anthropic":
            return await self._call_anthropic(system_prompt, user_prompt, history)
        else:
            return "LLM provider not configured"
    
    async def _stream_response(
        self,
        system_prompt: str,
        user_prompt: str,
        history: Optional[list[dict]] = None,
    ) -> AsyncGenerator[str, None]:
        """
        Stream response from LLM.
        
        Args:
            system_prompt: System prompt
            user_prompt: User prompt
            history: Conversation history
            
        Yields:
            Response chunks
        """
        if self.provider == "groq":
            async for chunk in self._stream_groq(system_prompt, user_prompt, history):
                yield chunk
        elif self.provider == "anthropic":
            async for chunk in self._stream_anthropic(system_prompt, user_prompt, history):
                yield chunk
        else:
            yield "LLM provider not configured"
    
    async def _call_groq(
        self,
        system_prompt: str,
        user_prompt: str,
        history: Optional[list[dict]] = None,
    ) -> str:
        """Call Groq API (non-streaming)."""
        if not self.settings.groq_api_key:
            return "Groq API key not configured"
        
        messages = [{"role": "system", "content": system_prompt}]
        if history:
            messages.extend(history)
        messages.append({"role": "user", "content": user_prompt})
        
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                response = await client.post(
                    self.GROQ_API_URL,
                    headers={
                        "Authorization": f"Bearer {self.settings.groq_api_key}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": self.model,
                        "messages": messages,
                        "temperature": 0.3,
                        "max_tokens": 2000,
                    },
                )
                
                if response.status_code == 200:
                    data = response.json()
                    return data["choices"][0]["message"]["content"]
                else:
                    logger.error(f"Groq API error: {response.text}")
                    return f"API error: {response.status_code}"
                    
        except Exception as e:
            logger.error(f"Groq API call failed: {e}")
            return f"Error: {str(e)}"
    
    async def _stream_groq(
        self,
        system_prompt: str,
        user_prompt: str,
        history: Optional[list[dict]] = None,
    ) -> AsyncGenerator[str, None]:
        """Stream from Groq API."""
        if not self.settings.groq_api_key:
            yield "Groq API key not configured"
            return
        
        messages = [{"role": "system", "content": system_prompt}]
        if history:
            messages.extend(history)
        messages.append({"role": "user", "content": user_prompt})
        
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                async with client.stream(
                    "POST",
                    self.GROQ_API_URL,
                    headers={
                        "Authorization": f"Bearer {self.settings.groq_api_key}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": self.model,
                        "messages": messages,
                        "temperature": 0.3,
                        "max_tokens": 2000,
                        "stream": True,
                    },
                ) as response:
                    async for line in response.aiter_lines():
                        if line.startswith("data: "):
                            data = line[6:]
                            if data == "[DONE]":
                                break
                            try:
                                chunk = json.loads(data)
                                content = chunk["choices"][0]["delta"].get("content", "")
                                if content:
                                    yield content
                            except json.JSONDecodeError:
                                continue
                                
        except Exception as e:
            logger.error(f"Groq streaming error: {e}")
            yield f"Error: {str(e)}"
    
    async def _call_anthropic(
        self,
        system_prompt: str,
        user_prompt: str,
        history: Optional[list[dict]] = None,
    ) -> str:
        """Call Anthropic API (non-streaming)."""
        if not self.settings.anthropic_api_key:
            return "Anthropic API key not configured"
        
        messages = []
        if history:
            messages.extend(history)
        messages.append({"role": "user", "content": user_prompt})
        
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                response = await client.post(
                    self.ANTHROPIC_API_URL,
                    headers={
                        "x-api-key": self.settings.anthropic_api_key,
                        "anthropic-version": "2024-01-01",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": self.model if "claude" in self.model else "claude-3-sonnet-20240229",
                        "system": system_prompt,
                        "messages": messages,
                        "max_tokens": 2000,
                    },
                )
                
                if response.status_code == 200:
                    data = response.json()
                    return data["content"][0]["text"]
                else:
                    logger.error(f"Anthropic API error: {response.text}")
                    return f"API error: {response.status_code}"
                    
        except Exception as e:
            logger.error(f"Anthropic API call failed: {e}")
            return f"Error: {str(e)}"
    
    async def _stream_anthropic(
        self,
        system_prompt: str,
        user_prompt: str,
        history: Optional[list[dict]] = None,
    ) -> AsyncGenerator[str, None]:
        """Stream from Anthropic API."""
        if not self.settings.anthropic_api_key:
            yield "Anthropic API key not configured"
            return
        
        messages = []
        if history:
            messages.extend(history)
        messages.append({"role": "user", "content": user_prompt})
        
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                async with client.stream(
                    "POST",
                    self.ANTHROPIC_API_URL,
                    headers={
                        "x-api-key": self.settings.anthropic_api_key,
                        "anthropic-version": "2024-01-01",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": self.model if "claude" in self.model else "claude-3-sonnet-20240229",
                        "system": system_prompt,
                        "messages": messages,
                        "max_tokens": 2000,
                        "stream": True,
                    },
                ) as response:
                    async for line in response.aiter_lines():
                        if line.startswith("data: "):
                            data = line[6:]
                            try:
                                event = json.loads(data)
                                if event["type"] == "content_block_delta":
                                    text = event["delta"].get("text", "")
                                    if text:
                                        yield text
                            except json.JSONDecodeError:
                                continue
                                
        except Exception as e:
            logger.error(f"Anthropic streaming error: {e}")
            yield f"Error: {str(e)}"
