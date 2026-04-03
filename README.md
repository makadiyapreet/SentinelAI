# 🛡️ SentinelAI

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11+-blue.svg" alt="Python">
  <img src="https://img.shields.io/badge/FastAPI-0.104+-green.svg" alt="FastAPI">
  <img src="https://img.shields.io/badge/React-18+-61DAFB.svg" alt="React">
  <img src="https://img.shields.io/badge/PostgreSQL-15-336791.svg" alt="PostgreSQL">
  <img src="https://img.shields.io/badge/Redis-7+-DC382D.svg" alt="Redis">
  <img src="https://img.shields.io/badge/Docker-Compose-2496ED.svg" alt="Docker">
  <img src="https://img.shields.io/badge/OWASP-Top%2010%20(2021)-orange.svg" alt="OWASP">
  <img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License">
</p>

<h3 align="center">🔒 Intelligent Web Application Firewall & Threat Detection System</h3>

<p align="center">
  <strong>Production-grade AI-powered WAF covering full OWASP Top 10 (2021)</strong><br>
  Real-time detection • ML anomaly detection • SIEM dashboard • AI-powered explanations
</p>

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Features](#-features)
- [Architecture](#-architecture)
- [Quick Start](#-quick-start)
- [Detailed Setup Guide](#-detailed-setup-guide)
- [Configuration](#-configuration)
- [API Reference](#-api-reference)
- [Frontend Dashboard](#-frontend-dashboard)
- [ML Model Training](#-ml-model-training)
- [Testing](#-testing)
- [Deployment](#-deployment)
- [Troubleshooting](#-troubleshooting)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🎯 Overview

SentinelAI is a **placement-grade, production-ready** Web Application Firewall that provides comprehensive protection against web attacks. Comparable to junior versions of **Cloudflare WAF**, **Imperva**, and **F5 Advanced WAF**.

### What Makes SentinelAI Special?

- **17 integrated security modules** working together
- **Full OWASP Top 10 (2021) coverage** with compliance reporting
- **AI-powered attack explanations** using Groq/Claude API
- **Real-time SIEM dashboard** with WebSocket live feed
- **ML-based anomaly detection** (Isolation Forest + Logistic Regression)
- **Zero-day protection** via virtual patching
- **Threat intelligence integration** (AbuseIPDB, VirusTotal, Tor exit nodes)

---

## ✨ Features

### Core Protection Modules

| # | Module | Description | Key Technologies |
|---|--------|-------------|------------------|
| 1 | **Request Interceptor** | Multi-layer payload normalization | FastAPI middleware |
| 2 | **Rule-Based Detection** | 40+ regex patterns for OWASP Top 10 | PostgreSQL, hot-reload |
| 3 | **ML Anomaly Detection** | Ensemble model for unknown attacks | scikit-learn, joblib |
| 4 | **Auto IP Blocking** | Three-strike system with TTL | Redis, country/ASN blocking |
| 5 | **Behavioral Analysis** | Bot, brute force, slowloris detection | Sliding window counters |
| 6 | **API Security** | JWT attacks, BOLA/IDOR, rate limiting | Token bucket algorithm |
| 7 | **Virtual Patching** | Zero-day protection without code changes | CVE-based rules |
| 8 | **File Upload Security** | MIME, magic bytes, malware scan | Content analysis |
| 9 | **Forensic Logging** | Tamper-evident audit trail | SHA-256 hash chain |
| 10 | **SIEM Dashboard** | Real-time monitoring UI | React, WebSocket, Recharts |
| 11 | **AI Explanation** | LLM-powered attack analysis | Groq/Anthropic API |
| 12 | **Alert System** | Multi-channel notifications | Telegram, Email, Slack |
| 13 | **GeoIP Tracking** | Attack origin mapping | ip-api.com, MaxMind |
| 14 | **Honeypot Traps** | Decoy endpoints | Canary tokens |
| 15 | **PDF Reports** | Security report generation | ReportLab |
| 16 | **Threat Intelligence** | External reputation data | AbuseIPDB, VirusTotal |
| 17 | **DevOps API** | CI/CD rule management | REST API, OpenAPI |

### OWASP Top 10 (2021) Coverage

| Category | Status | Detection Methods |
|----------|:------:|-------------------|
| **A01** Broken Access Control | ✅ | Path traversal (`../`), forced browsing, IDOR |
| **A02** Cryptographic Failures | ✅ | Sensitive data in URLs (`password=`, `token=`) |
| **A03** Injection | ✅ | SQL, XSS, Command, LDAP, NoSQL, XPath |
| **A04** Insecure Design | ✅ | API pattern analysis, mass assignment |
| **A05** Security Misconfiguration | ✅ | `.env`, `.git`, `phpinfo.php` access |
| **A06** Vulnerable Components | ✅ | Known exploit signatures in payloads |
| **A07** Auth Failures | ✅ | Brute force, credential stuffing detection |
| **A08** Software Integrity | ✅ | JWT `alg:none` attack, unsigned tokens |
| **A09** Logging Failures | ✅ | All events logged with hash chain |
| **A10** SSRF | ✅ | `localhost`, `169.254.169.254`, internal IPs |

### Security Headers (Auto-Injected)

Every response includes these protective headers:

```
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
X-XSS-Protection: 1; mode=block
Content-Security-Policy: default-src 'self'
Strict-Transport-Security: max-age=31536000; includeSubDomains
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

---

## 🏗️ Architecture

```
                                    ┌─────────────────┐
                                    │   React SIEM    │
                                    │   Dashboard     │
                                    │   (Port 3000)   │
                                    └────────┬────────┘
                                             │ WebSocket
                                             ▼
┌──────────┐      ┌──────────┐      ┌─────────────────┐      ┌──────────────┐
│  Client  │─────▶│  Nginx   │─────▶│   FastAPI WAF   │─────▶│  Backend App │
│ Browser  │      │ (TLS/443)│      │   (Port 8000)   │      │  (Optional)  │
└──────────┘      └──────────┘      └────────┬────────┘      └──────────────┘
                                             │
                    ┌────────────────────────┼────────────────────────┐
                    │                        │                        │
                    ▼                        ▼                        ▼
           ┌──────────────┐         ┌──────────────┐         ┌──────────────┐
           │    Redis     │         │  PostgreSQL  │         │   ML Model   │
           │  (Blocklist) │         │   (Logs/DB)  │         │   (Scoring)  │
           └──────────────┘         └──────────────┘         └──────────────┘
                                             │
                    ┌────────────────────────┼────────────────────────┐
                    │                        │                        │
                    ▼                        ▼                        ▼
           ┌──────────────┐         ┌──────────────┐         ┌──────────────┐
           │  Groq/Claude │         │  AbuseIPDB   │         │   Telegram   │
           │  (AI Explain)│         │  (Threat TI) │         │   (Alerts)   │
           └──────────────┘         └──────────────┘         └──────────────┘
```

### Request Flow

```
Request → Nginx → WAF Middleware:
   │
   ├─1─▶ Extract (IP, headers, body, params)
   ├─2─▶ Normalize (URL decode → HTML decode → base64 → Unicode)
   ├─3─▶ Check Blocklist (Redis)
   ├─4─▶ Rule Engine (40+ patterns)
   ├─5─▶ ML Engine (Isolation Forest + LR)
   ├─6─▶ Behavioral Analysis
   │
   └─▶ Decision:
        ├─ ALLOW  → Forward to backend
        ├─ BLOCK  → 403 JSON + Log + Strike
        └─ CHALLENGE → CAPTCHA page
```

---

## 🚀 Quick Start

### Prerequisites

- **Docker** & **Docker Compose** (v2.0+)
- **Git**
- **8GB RAM** minimum (recommended: 16GB)
- **Ports available**: 80, 443, 3000, 5432, 6379, 8000, 8080

### One-Command Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/SentinelAI.git
cd SentinelAI

# Copy environment file and configure
cp docker/.env.example docker/.env

# Start all services
cd docker
docker-compose up -d

# View logs
docker-compose logs -f
```

### Access Points

| Service | URL | Description |
|---------|-----|-------------|
| Dashboard | http://localhost:3000 | SIEM monitoring UI |
| WAF API | http://localhost:8000 | FastAPI backend |
| API Docs | http://localhost:8000/docs | Swagger/OpenAPI |
| DVWA | http://localhost:8080 | Test target (vulnerable app) |
| PostgreSQL | localhost:5432 | Database |
| Redis | localhost:6379 | Cache/Blocklist |

### Default Credentials

| Service | Username | Password |
|---------|----------|----------|
| Dashboard | `admin` | `admin123` (change immediately!) |
| DVWA | `admin` | `password` |
| PostgreSQL | `sentinel` | Set in `.env` file |

---

## 📖 Detailed Setup Guide

### Step 1: Clone Repository

```bash
git clone https://github.com/yourusername/SentinelAI.git
cd SentinelAI
```

### Step 2: Configure Environment

```bash
# Copy example environment file
cp docker/.env.example docker/.env

# Edit with your settings
nano docker/.env
```

**Required Configuration:**

```env
# Database (REQUIRED - change default password!)
POSTGRES_PASSWORD=your_secure_password_here

# Security Key (REQUIRED - generate a random 32+ char string)
SECRET_KEY=your-super-secret-key-minimum-32-characters-long

# WAF Mode: BLOCK, MONITOR, or CHALLENGE
WAF_MODE=BLOCK
```

**Optional API Keys (for full functionality):**

```env
# AI Explanation (choose one)
GROQ_API_KEY=gsk_xxxxxxxxxxxx           # Get from: https://console.groq.com
ANTHROPIC_API_KEY=sk-ant-xxxxxxxxxxxx   # Get from: https://console.anthropic.com

# Threat Intelligence
ABUSEIPDB_API_KEY=xxxxxxxxxxxx          # Get from: https://www.abuseipdb.com/account/api
VIRUSTOTAL_API_KEY=xxxxxxxxxxxx         # Get from: https://www.virustotal.com/gui/my-apikey

# Telegram Alerts
TELEGRAM_BOT_TOKEN=123456789:ABCdef     # Get from: @BotFather on Telegram
TELEGRAM_CHAT_ID=-1001234567890         # Your group/channel ID

# Email Alerts (SMTP)
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-email@gmail.com
SMTP_PASSWORD=your-app-password         # For Gmail, use App Password
ALERT_EMAIL_FROM=sentinelai@yourdomain.com
ALERT_EMAIL_TO=security-team@yourdomain.com

# Slack Alerts
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/xxx/xxx/xxx
```

### Step 3: Generate SSL Certificates (Optional for HTTPS)

For development (self-signed):

```bash
cd docker/ssl
openssl req -x509 -newkey rsa:4096 \
    -keyout key.pem -out cert.pem \
    -days 365 -nodes \
    -subj "/CN=localhost"
```

For production, use Let's Encrypt:

```bash
# Install certbot
sudo apt install certbot

# Generate certificate
sudo certbot certonly --standalone -d yourdomain.com

# Copy to ssl directory
sudo cp /etc/letsencrypt/live/yourdomain.com/fullchain.pem docker/ssl/cert.pem
sudo cp /etc/letsencrypt/live/yourdomain.com/privkey.pem docker/ssl/key.pem
```

### Step 4: Train ML Models

```bash
# Option 1: Using Docker
docker-compose run --rm backend python -m ml_model.train

# Option 2: Locally (requires Python 3.11+)
cd ml_model
pip install -r ../backend/requirements.txt
python train.py
```

This generates:
- `ml_model/model.joblib` - Isolation Forest model
- `ml_model/lr_model.joblib` - Logistic Regression model
- `ml_model/scaler.joblib` - Feature scaler

### Step 5: Start Services

```bash
cd docker
docker-compose up -d
```

**Check service health:**

```bash
# View all services
docker-compose ps

# Check WAF health
curl http://localhost:8000/health

# View logs
docker-compose logs -f backend
docker-compose logs -f frontend
```

### Step 6: Seed Initial Data

```bash
# Seed WAF rules into database
docker-compose exec backend python scripts/seed_rules.py

# Sync threat intelligence
docker-compose exec backend python scripts/sync_threat_intel.py
```

### Step 7: Access Dashboard

Open http://localhost:3000 in your browser.

Default login: `admin` / `admin123`

**⚠️ Change the default password immediately!**

---

## ⚙️ Configuration

### Environment Variables Reference

| Variable | Description | Default | Required |
|----------|-------------|---------|:--------:|
| `SECRET_KEY` | JWT signing key (32+ chars) | - | ✅ |
| `POSTGRES_PASSWORD` | Database password | - | ✅ |
| `WAF_MODE` | Operating mode: `BLOCK`, `MONITOR`, `CHALLENGE` | `BLOCK` | |
| `DEBUG` | Enable debug mode | `false` | |
| `GROQ_API_KEY` | Groq API key for AI explanations | - | |
| `ANTHROPIC_API_KEY` | Anthropic API key (alternative) | - | |
| `ABUSEIPDB_API_KEY` | AbuseIPDB threat intel | - | |
| `VIRUSTOTAL_API_KEY` | VirusTotal lookups | - | |
| `TELEGRAM_BOT_TOKEN` | Telegram bot token | - | |
| `TELEGRAM_CHAT_ID` | Telegram chat ID | - | |
| `SLACK_WEBHOOK_URL` | Slack webhook URL | - | |
| `SMTP_HOST` | SMTP server hostname | - | |
| `SMTP_PORT` | SMTP server port | `587` | |
| `SMTP_USER` | SMTP username | - | |
| `SMTP_PASSWORD` | SMTP password | - | |

### WAF Operating Modes

| Mode | Behavior |
|------|----------|
| `BLOCK` | Detect and block malicious requests (403 response) |
| `MONITOR` | Detect and log only (allow all traffic) - for tuning |
| `CHALLENGE` | Return CAPTCHA for medium severity, block high/critical |

### Configuring Detection Rules

Rules can be managed via:

1. **Dashboard UI** → Rules page
2. **REST API** → `POST /api/waf/rules`
3. **Database seed** → `scripts/seed_rules.py`

**Rule Format:**

```json
{
  "name": "SQL Injection - Union Select",
  "pattern": "(?i)union\\s+(all\\s+)?select",
  "attack_type": "SQL_INJECTION",
  "owasp_category": "A03_INJECTION",
  "severity": "HIGH",
  "target": "all",
  "enabled": true,
  "mode": "BLOCK"
}
```

---

## 📡 API Reference

### Health Check

```bash
GET /health
```

Response:
```json
{
  "status": "healthy",
  "version": "1.0.0",
  "timestamp": "2024-03-31T12:00:00Z",
  "uptime_seconds": 3600,
  "components": {
    "waf": "healthy",
    "redis": "healthy",
    "database": "healthy",
    "ml_model": "healthy"
  }
}
```

### WAF Status

```bash
GET /api/waf/status
```

### Get Attack Logs

```bash
GET /api/logs?limit=100&offset=0&severity=HIGH
```

### Block IP Manually

```bash
POST /api/waf/block
Content-Type: application/json

{
  "ip": "192.168.1.100",
  "reason": "Manual block - suspicious activity",
  "duration": 3600
}
```

### Unblock IP

```bash
DELETE /api/waf/block/192.168.1.100
```

### Get Rules

```bash
GET /api/rules
```

### Create Rule

```bash
POST /api/rules
Content-Type: application/json

{
  "name": "Custom SQL Pattern",
  "pattern": "(?i)exec\\s+xp_",
  "attack_type": "SQL_INJECTION",
  "severity": "CRITICAL"
}
```

### AI Explain Attack

```bash
POST /api/ai/explain
Content-Type: application/json

{
  "log_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

### Generate PDF Report

```bash
POST /api/reports/generate
Content-Type: application/json

{
  "start_date": "2024-03-01",
  "end_date": "2024-03-31",
  "include_ai_summary": true
}
```

### Import Rules (CI/CD)

```bash
POST /api/waf/rules/import
Content-Type: application/json

{
  "rules": [...],
  "replace_existing": false
}
```

### Export Rules

```bash
GET /api/waf/rules/export
```

---

## 🖥️ Frontend Dashboard

### Pages

| Page | Description |
|------|-------------|
| **Dashboard** | Overview with metrics, charts, world map, live feed |
| **Logs** | Searchable attack log table with AI explain button |
| **Rules** | Manage detection rules and virtual patches |
| **Alerts** | Alert history and notification settings |
| **Reports** | Generate and download PDF security reports |
| **Threat Intel** | IP reputation lookup and blocklist management |
| **Settings** | WAF configuration, RBAC, integrations |

### Dashboard Widgets

- **Metric Cards**: Total blocked, active blocks, requests/min, top attack type
- **Attack Distribution Chart**: Donut chart by attack type
- **Hourly Volume**: Bar chart of attacks per hour (24h)
- **Live Traffic**: Line chart of traffic vs blocked (60 min)
- **World Map**: Attack origins with severity-coded markers
- **OWASP Grid**: Compliance panel showing triggered categories
- **Live Feed**: Real-time WebSocket event stream

### WebSocket Connection

Connect to live events:

```javascript
const ws = new WebSocket('ws://localhost:8000/ws/events');

ws.onmessage = (event) => {
  const data = JSON.parse(event.data);
  
  if (data.type === 'attack') {
    console.log('Attack detected:', data);
  }
};

// Keep-alive ping
setInterval(() => ws.send('ping'), 30000);
```

---

## 🤖 ML Model Training

### Feature Engineering

The ML model extracts 15 features from each request:

| Feature | Description |
|---------|-------------|
| `total_payload_length` | Combined length of path + query + body |
| `url_length` | URL path length |
| `body_length` | Request body length |
| `special_char_count` | Count of `< > ' " ; = ( )` |
| `shannon_entropy` | Payload randomness measure |
| `http_verb_encoded` | GET=0, POST=1, PUT=2, etc. |
| `url_path_depth` | Number of `/` in path |
| `num_query_params` | Count of query parameters |
| `num_unique_chars` | Unique characters in payload |
| `digit_ratio` | Proportion of digits |
| `uppercase_ratio` | Proportion of uppercase |
| `body_url_ratio` | Body length / URL length |
| `content_type_encoded` | Content-type category |
| `request_hour` | Hour of day (0-23) |
| `non_printable_ratio` | Non-printable character ratio |

### Training Process

```bash
cd ml_model
python train.py
```

This:
1. Generates 10,000 synthetic normal requests
2. Generates 2,000 synthetic attack requests
3. Trains Isolation Forest (contamination=0.05)
4. Trains Logistic Regression on labeled data
5. Fits StandardScaler for feature normalization
6. Saves models as `.joblib` files
7. Reports precision, recall, F1 scores

### Scheduled Retraining

Set up weekly cron job:

```bash
# Edit crontab
crontab -e

# Add weekly retraining (Sunday 3 AM)
0 3 * * 0 cd /path/to/SentinelAI && docker-compose exec backend python scripts/retrain_model.py
```

---

## 🧪 Testing

### Run Unit Tests

```bash
# All tests
docker-compose exec backend pytest tests/ -v

# Specific test file
docker-compose exec backend pytest tests/test_detector.py -v

# With coverage
docker-compose exec backend pytest tests/ --cov=. --cov-report=html
```

### Test Attack Detection

```bash
# SQL Injection
curl "http://localhost:8000/api/test?id=1' OR 1=1--"

# XSS
curl "http://localhost:8000/api/test?q=<script>alert(1)</script>"

# Path Traversal
curl "http://localhost:8000/../../etc/passwd"

# Command Injection
curl "http://localhost:8000/api/test?cmd=;cat /etc/passwd"

# Honeypot Trigger
curl "http://localhost:8000/wp-admin"
curl "http://localhost:8000/.env"
```

### Security Testing Tools

**Using Burp Suite:**
1. Configure proxy to `localhost:8080`
2. Target the WAF at `localhost:8000`
3. Use Intruder with attack payloads

**Using OWASP ZAP:**
```bash
# Run ZAP in Docker
docker run -t owasp/zap2docker-stable zap-baseline.py \
    -t http://host.docker.internal:8000
```

**Using sqlmap:**
```bash
# Test SQL injection detection
sqlmap -u "http://localhost:8000/api/test?id=1" --batch
```

### Load Testing

```bash
# Install locust
pip install locust

# Run load test
locust -f tests/locustfile.py --host=http://localhost:8000
```

Example `locustfile.py`:
```python
from locust import HttpUser, task, between

class WAFUser(HttpUser):
    wait_time = between(0.1, 0.5)
    
    @task(10)
    def normal_request(self):
        self.client.get("/api/test?q=hello")
    
    @task(1)
    def attack_request(self):
        self.client.get("/api/test?q=' OR 1=1--")
```

---

## 🚢 Deployment

### Production Checklist

- [ ] Change all default passwords
- [ ] Set `WAF_MODE=BLOCK`
- [ ] Set `DEBUG=false`
- [ ] Configure SSL certificates
- [ ] Set up monitoring (Prometheus/Grafana)
- [ ] Configure backup schedules
- [ ] Set up log rotation
- [ ] Configure alerting thresholds
- [ ] Review and tune detection rules
- [ ] Run ML model training with production data

### Docker Compose (Production)

```yaml
# docker-compose.prod.yml
version: '3.8'

services:
  backend:
    image: sentinelai/backend:latest
    restart: always
    environment:
      - WAF_MODE=BLOCK
      - DEBUG=false
    deploy:
      replicas: 3
      resources:
        limits:
          cpus: '2'
          memory: 4G
```

### Kubernetes Deployment

```yaml
# k8s/deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sentinelai-waf
spec:
  replicas: 3
  selector:
    matchLabels:
      app: sentinelai-waf
  template:
    spec:
      containers:
      - name: waf
        image: sentinelai/backend:latest
        ports:
        - containerPort: 8000
        resources:
          limits:
            memory: "4Gi"
            cpu: "2000m"
        livenessProbe:
          httpGet:
            path: /health
            port: 8000
          initialDelaySeconds: 30
          periodSeconds: 10
```

### Monitoring

**Prometheus metrics endpoint:**
```
GET /metrics
```

**Key metrics:**
- `waf_requests_total` - Total requests processed
- `waf_blocked_total` - Total blocked requests
- `waf_latency_seconds` - Request processing latency
- `waf_ml_score_histogram` - ML anomaly score distribution

---

## 🔧 Troubleshooting

### Common Issues

**1. Database connection failed**
```bash
# Check PostgreSQL is running
docker-compose ps postgres

# Check logs
docker-compose logs postgres

# Verify connection
docker-compose exec postgres psql -U sentinel -d sentinelai -c "SELECT 1"
```

**2. Redis connection failed**
```bash
# Check Redis is running
docker-compose ps redis

# Test connection
docker-compose exec redis redis-cli ping
```

**3. ML model not found**
```bash
# Train the model
docker-compose exec backend python -m ml_model.train

# Verify files exist
ls -la ml_model/*.joblib
```

**4. Frontend not loading**
```bash
# Check frontend logs
docker-compose logs frontend

# Rebuild if needed
docker-compose build frontend
docker-compose up -d frontend
```

**5. WebSocket not connecting**
```bash
# Check CORS settings
# Ensure frontend URL is in CORS_ORIGINS

# Check Nginx WebSocket proxy
# Verify upgrade headers in nginx.conf
```

### Debug Mode

Enable debug logging:

```env
DEBUG=true
LOG_LEVEL=DEBUG
```

View detailed logs:
```bash
docker-compose logs -f backend 2>&1 | grep -E "(ERROR|WARNING|DEBUG)"
```

### Performance Tuning

**Increase workers:**
```env
WORKERS=4
```

**Redis connection pool:**
```env
REDIS_POOL_SIZE=20
```

**Database connection pool:**
```env
DB_POOL_SIZE=20
DB_MAX_OVERFLOW=10
```

---

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md).

### Development Setup

```bash
# Clone repo
git clone https://github.com/yourusername/SentinelAI.git
cd SentinelAI

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# or: venv\Scripts\activate  # Windows

# Install dependencies
pip install -r backend/requirements.txt

# Install dev dependencies
pip install pytest pytest-cov black isort mypy

# Run tests
pytest tests/ -v

# Format code
black backend/
isort backend/
```

### Code Style

- Python: Black formatter, isort for imports
- JavaScript: Prettier, ESLint
- Commits: Conventional Commits format

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgments

- [OWASP](https://owasp.org/) for security guidelines
- [FastAPI](https://fastapi.tiangolo.com/) for the amazing framework
- [scikit-learn](https://scikit-learn.org/) for ML capabilities
- [Recharts](https://recharts.org/) for visualization
- [Groq](https://groq.com/) for AI capabilities

---

## 📞 Support

- **Documentation**: This README
- **Issues**: [GitHub Issues](https://github.com/yourusername/SentinelAI/issues)
- **Discussions**: [GitHub Discussions](https://github.com/yourusername/SentinelAI/discussions)

---

<p align="center">
  <strong>Built with ❤️ for the security community</strong><br>
  <sub>⭐ Star this repo if you find it useful!</sub>
</p>
