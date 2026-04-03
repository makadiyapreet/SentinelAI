# 🚀 SentinelAI - Complete Setup Guide

This guide walks you through setting up SentinelAI from scratch, including all required API keys and configurations.

---

## 📋 Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Clone Repository](#2-clone-repository)
3. [API Keys Setup](#3-api-keys-setup)
4. [Environment Configuration](#4-environment-configuration)
5. [SSL Certificates (Free Options)](#5-ssl-certificates)
6. [Start Services](#6-start-services)
7. [Train ML Models](#7-train-ml-models)
8. [Seed Initial Data](#8-seed-initial-data)
9. [Verify Installation](#9-verify-installation)
10. [Access the Dashboard](#10-access-the-dashboard)
11. [Test the WAF](#11-test-the-waf)
12. [Production Deployment (Free Options)](#12-production-deployment)

---

## 1. Prerequisites

### Required Software (Mac)

| Software | Version | Installation |
|----------|---------|--------------|
| Docker Desktop | 20.10+ | `brew install --cask docker` or [Download](https://docs.docker.com/desktop/install/mac-install/) |
| Docker Compose | 2.0+ | Included with Docker Desktop |
| Git | 2.30+ | `brew install git` (or Xcode Command Line Tools) |
| Homebrew | Latest | [brew.sh](https://brew.sh) |

```bash
# Quick install all prerequisites (Mac)
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
brew install git
brew install --cask docker

# Start Docker Desktop, then verify
docker --version
docker-compose --version
```

### System Requirements

| Resource | Minimum | Recommended |
|----------|---------|-------------|
| CPU | 2 cores | 4+ cores |
| RAM | 8 GB | 16 GB |
| Disk | 20 GB | 50 GB SSD |
| Network | 100 Mbps | 1 Gbps |

### Required Ports

Make sure these ports are available:

| Port | Service |
|------|---------|
| 80 | Nginx HTTP |
| 443 | Nginx HTTPS |
| 3000 | React Dashboard |
| 5432 | PostgreSQL |
| 6379 | Redis |
| 8000 | FastAPI WAF |
| 8080 | DVWA (test target) |

Check port availability:
```bash
# Mac
lsof -i :80 -i :443 -i :3000 -i :5432 -i :6379 -i :8000 -i :8080
```

<details>
<summary>Linux/Windows Commands (click to expand)</summary>

```bash
# Linux
lsof -i :80 -i :443 -i :3000 -i :5432 -i :6379 -i :8000 -i :8080

# Windows PowerShell
netstat -an | findstr "80 443 3000 5432 6379 8000 8080"
```
</details>

---

## 2. Clone Repository

```bash
# Clone the repository
git clone https://github.com/yourusername/SentinelAI.git

# Enter project directory
cd SentinelAI

# Verify structure
ls -la
# Should show: backend/ frontend/ ml_model/ docker/ tests/ scripts/
```

---

## 3. API Keys Setup

SentinelAI integrates with several external services. Here's how to get each API key:

### 3.1 AI Explanation (Choose One)

#### Option A: Groq API (Recommended - Free Tier Available)

1. Go to [console.groq.com](https://console.groq.com)
2. Sign up or log in
3. Go to **API Keys** → **Create API Key**
4. Copy the key (starts with `gsk_`)

```env
GROQ_API_KEY=gsk_your_key_here
```

#### Option B: Anthropic Claude API

1. Go to [console.anthropic.com](https://console.anthropic.com)
2. Sign up or log in
3. Go to **API Keys** → **Create Key**
4. Copy the key (starts with `sk-ant-`)

```env
ANTHROPIC_API_KEY=sk-ant-your_key_here
```

### 3.2 Threat Intelligence

#### AbuseIPDB (Recommended)

1. Go to [abuseipdb.com](https://www.abuseipdb.com)
2. Sign up for a free account
3. Go to **Account** → **API**
4. Copy your API key

```env
ABUSEIPDB_API_KEY=your_key_here
```

**Free tier limits**: 1,000 checks/day

#### VirusTotal (Optional)

1. Go to [virustotal.com](https://www.virustotal.com)
2. Sign up for a free account
3. Go to **My API Key** in your profile
4. Copy the API key

```env
VIRUSTOTAL_API_KEY=your_key_here
```

**Free tier limits**: 500 requests/day, 4 requests/minute

### 3.3 Alerting - Telegram

#### Create a Telegram Bot

1. Open Telegram and search for `@BotFather`
2. Send `/newbot`
3. Follow prompts to name your bot
4. Copy the token (format: `123456789:ABCdefGHIjklMNO`)

```env
TELEGRAM_BOT_TOKEN=123456789:ABCdefGHIjklMNO
```

#### Get Chat ID

1. Create a group/channel or use existing one
2. Add your bot to the group
3. Send a message in the group
4. Visit: `https://api.telegram.org/bot<YOUR_TOKEN>/getUpdates`
5. Find `"chat":{"id":-1001234567890}` in the response

```env
TELEGRAM_CHAT_ID=-1001234567890
```

### 3.4 Alerting - Slack (Optional)

1. Go to [api.slack.com/apps](https://api.slack.com/apps)
2. Click **Create New App** → **From scratch**
3. Name it "SentinelAI" and select workspace
4. Go to **Incoming Webhooks** → Enable
5. Click **Add New Webhook to Workspace**
6. Select channel and copy webhook URL

```env
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/xxx/xxx/xxx
```

### 3.5 Alerting - Email (SMTP)

#### Using Gmail

1. Go to [myaccount.google.com](https://myaccount.google.com)
2. Go to **Security** → **2-Step Verification** (enable if not already)
3. Go to **Security** → **App passwords**
4. Select **Mail** and **Other** (custom name: SentinelAI)
5. Copy the 16-character password

```env
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-email@gmail.com
SMTP_PASSWORD=xxxx xxxx xxxx xxxx   # App password (no spaces)
ALERT_EMAIL_FROM=your-email@gmail.com
ALERT_EMAIL_TO=security-team@yourcompany.com
```

#### Using Other SMTP Providers

| Provider | Host | Port |
|----------|------|------|
| Gmail | smtp.gmail.com | 587 |
| Outlook | smtp.office365.com | 587 |
| SendGrid | smtp.sendgrid.net | 587 |
| Mailgun | smtp.mailgun.org | 587 |
| AWS SES | email-smtp.{region}.amazonaws.com | 587 |

---

## 4. Environment Configuration

### Create Environment File

```bash
# Copy the example file
cp docker/.env.example docker/.env

# Edit with your settings
nano docker/.env   # or use any text editor
```

### Complete .env File Example

```env
# =============================================================================
# SentinelAI Environment Configuration
# =============================================================================

# -----------------------------------------------------------------------------
# Database (REQUIRED)
# -----------------------------------------------------------------------------
POSTGRES_PASSWORD=SuperSecurePassword123!  # CHANGE THIS!

# -----------------------------------------------------------------------------
# Security (REQUIRED)
# -----------------------------------------------------------------------------
# Generate a random key: openssl rand -hex 32
SECRET_KEY=a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6

# -----------------------------------------------------------------------------
# WAF Settings
# -----------------------------------------------------------------------------
WAF_MODE=BLOCK          # BLOCK, MONITOR, or CHALLENGE
DEBUG=false             # Set true only for development

# -----------------------------------------------------------------------------
# AI / LLM APIs (for attack explanation)
# Choose one: GROQ or ANTHROPIC
# -----------------------------------------------------------------------------
GROQ_API_KEY=gsk_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

# Or use Anthropic instead:
# ANTHROPIC_API_KEY=sk-ant-xxxxxxxxxxxxxxxxxxxxxxxxxxxx

# -----------------------------------------------------------------------------
# Threat Intelligence
# -----------------------------------------------------------------------------
ABUSEIPDB_API_KEY=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
VIRUSTOTAL_API_KEY=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

# -----------------------------------------------------------------------------
# Alerting - Telegram
# -----------------------------------------------------------------------------
TELEGRAM_BOT_TOKEN=123456789:ABCdefGHIjklMNOpqrsTUVwxyz
TELEGRAM_CHAT_ID=-1001234567890

# -----------------------------------------------------------------------------
# Alerting - Slack (Optional)
# -----------------------------------------------------------------------------
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T00/B00/xxxx

# -----------------------------------------------------------------------------
# Alerting - Email (SMTP)
# -----------------------------------------------------------------------------
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-email@gmail.com
SMTP_PASSWORD=your-app-password
ALERT_EMAIL_FROM=sentinelai@yourdomain.com
ALERT_EMAIL_TO=security-team@yourdomain.com
```

### Generate Secret Key

```bash
# Using OpenSSL
openssl rand -hex 32

# Using Python
python -c "import secrets; print(secrets.token_hex(32))"
```

---

## 5. SSL Certificates

### Option A: Self-Signed Certificate (Local Development)

Best for local testing on `localhost`.

```bash
# Create SSL directory
mkdir -p docker/ssl
cd docker/ssl

# Generate self-signed certificate
openssl req -x509 -newkey rsa:4096 \
    -keyout key.pem \
    -out cert.pem \
    -days 365 \
    -nodes \
    -subj "/C=US/ST=State/L=City/O=SentinelAI/CN=localhost"

# Verify files created
ls -la
# Should show: cert.pem, key.pem

cd ../..
```

> **Note**: Your browser will show a security warning for self-signed certificates. Click "Advanced" → "Proceed" to continue.

### Option B: Free Public Access with ngrok (No Domain Required)

[ngrok](https://ngrok.com) provides free public URLs with HTTPS - no domain purchase needed!

```bash
# 1. Install ngrok (Mac)
brew install ngrok

# 2. Sign up at ngrok.com (free) and get auth token
ngrok config add-authtoken YOUR_AUTH_TOKEN

# 3. Start your services first
cd docker && docker-compose up -d

# 4. Expose your WAF (in a new terminal)
ngrok http 8000

# Output will show:
# Forwarding: https://abc123.ngrok-free.app -> http://localhost:8000
```

<details>
<summary>Linux/Windows Installation (click to expand)</summary>

```bash
# Linux
curl -s https://ngrok-agent.s3.amazonaws.com/ngrok.asc | \
  sudo tee /etc/apt/trusted.gpg.d/ngrok.asc >/dev/null && \
  echo "deb https://ngrok-agent.s3.amazonaws.com buster main" | \
  sudo tee /etc/apt/sources.list.d/ngrok.list && \
  sudo apt update && sudo apt install ngrok

# Windows - Download from https://ngrok.com/download
```
</details>

**Free tier limits**: 1 online ngrok process, 20 connections/min

### Option C: Free Domain-like URLs with nip.io

[nip.io](https://nip.io) provides free wildcard DNS - no registration required!

```bash
# Your local IP becomes a domain automatically
# Format: <anything>.<your-ip>.nip.io

# Find your local IP (Mac)
ipconfig getifaddr en0

# Example: If your IP is 192.168.1.100
# Access at: http://sentinelai.192.168.1.6.nip.io:8000

# For SSL with nip.io, use mkcert (local CA)
brew install mkcert
mkcert -install
mkcert "*.192.168.1.6.nip.io"

# Move certs to docker/ssl
mv *192.168.1.6.nip.io*.pem docker/ssl/
cd docker/ssl
mv *-key.pem key.pem
mv *.pem cert.pem
```

<details>
<summary>Linux Commands (click to expand)</summary>

```bash
# Find your local IP (Linux)
hostname -I

# Install mkcert (Linux)
sudo apt install mkcert
```
</details>

### Option D: LocalTunnel (Simple Free Alternative)

```bash
# Install Node.js if not already installed (Mac)
brew install node

# Install LocalTunnel
npm install -g localtunnel

# Expose your service
lt --port 8000 --subdomain sentinelai

# Access at: https://sentinelai.loca.lt
```

### Comparison of Free Options

| Option | HTTPS | Custom Subdomain | Persistent URL | Best For |
|--------|-------|------------------|----------------|----------|
| Self-signed | ✅ | ❌ (localhost only) | ✅ | Local dev |
| ngrok | ✅ | ❌ (free tier) | ❌ | Quick demos |
| nip.io | With mkcert | ✅ | ✅ | LAN testing |
| LocalTunnel | ✅ | ✅ | ❌ | Sharing locally |

---

## 6. Start Services

### Start All Services

```bash
cd docker

# Build and start (first time)
docker-compose up -d --build

# Or just start (subsequent times)
docker-compose up -d
```

### Check Service Status

```bash
# View all containers
docker-compose ps

# Expected output:
# NAME                  STATUS
# sentinelai-backend    Up (healthy)
# sentinelai-frontend   Up
# sentinelai-postgres   Up (healthy)
# sentinelai-redis      Up (healthy)
# sentinelai-nginx      Up
# sentinelai-dvwa       Up
```

### View Logs

```bash
# All services
docker-compose logs -f

# Specific service
docker-compose logs -f backend
docker-compose logs -f frontend
docker-compose logs -f postgres
```

### Troubleshooting Startup Issues

```bash
# If a service fails, check its logs
docker-compose logs backend

# Restart a specific service
docker-compose restart backend

# Rebuild a service
docker-compose build --no-cache backend
docker-compose up -d backend

# Full reset (WARNING: deletes data)
docker-compose down -v
docker-compose up -d --build
```

---

## 7. Train ML Models

The ML models must be trained before the WAF can detect anomalies.

### Option A: Using Docker (Recommended)

```bash
# Run training inside the container
docker-compose exec backend python -m ml_model.train

# Expected output:
# Training Isolation Forest...
# Training Logistic Regression...
# Models saved to ml_model/
# Isolation Forest - F1: 0.95
# Logistic Regression - F1: 0.97
```

### Option B: Local Training

```bash
# Install dependencies
pip install scikit-learn pandas numpy joblib

# Run training
cd ml_model
python train.py
```

### Verify Models Created

```bash
ls -la ml_model/

# Should show:
# model.joblib      (~1-5 MB)
# lr_model.joblib   (~100 KB)
# scaler.joblib     (~10 KB)
```

---

## 8. Seed Initial Data

### Seed WAF Rules

```bash
# This loads 40+ OWASP detection rules into the database
docker-compose exec backend python scripts/seed_rules.py

# Expected output:
# Seeding WAF rules...
# Created 45 rules
# Seeding complete!
```

### Sync Threat Intelligence

```bash
# This downloads and caches threat intelligence data
docker-compose exec backend python scripts/sync_threat_intel.py

# Expected output:
# Syncing Tor exit nodes...
# Downloaded 1200 exit nodes
# Syncing AbuseIPDB blacklist...
# Downloaded 1000 malicious IPs
# Sync complete!
```

### Create/Update Admin User

The database schema uses `email` as the primary identifier. Here's how to manage the admin user:

**View all users:**
```bash
docker-compose exec postgres psql -U sentinel -d sentinelai -c "SELECT id, email, role, is_active FROM users;"
```

**Create a new admin user:**
```bash
docker-compose exec backend python << 'EOF'
import asyncio
from argon2 import PasswordHasher
from database import get_db_session, init_db
from models import User
import uuid

async def create_admin():
    await init_db()
    
    # Use Argon2 instead of bcrypt for better security
    ph = PasswordHasher()
    password_hash = ph.hash("admin123")
    
    async with get_db_session() as session:
        admin = User(
            id=uuid.uuid4(),
            email='admin@sentinel.local',
            password_hash=password_hash,
            full_name='Admin User',
            role='ADMIN',
            is_active=True
        )
        session.add(admin)
        await session.commit()
    
    print('✓ Admin user created!')
    print('  Email: admin@sentinel.local')
    print('  Password: admin123')
    print('  (Change password immediately after login)')

asyncio.run(create_admin())
EOF
```

**Change password for existing user:**
```bash
docker-compose exec backend python << 'EOF'
import asyncio
from argon2 import PasswordHasher
from database import get_db_session
from models import User
from sqlalchemy import select

async def change_password():
    new_password = "newpassword123"
    user_email = "admin@sentinel.local"
    
    ph = PasswordHasher()
    password_hash = ph.hash(new_password)
    
    async with get_db_session() as session:
        result = await session.execute(
            select(User).where(User.email == user_email)
        )
        user = result.scalar_one_or_none()
        
        if user:
            user.password_hash = password_hash
            await session.commit()
            print(f'✓ Password changed for {user_email}')
        else:
            print(f'✗ User {user_email} not found')

asyncio.run(change_password())
EOF
```

---

## 9. Verify Installation

### Check Health Endpoint

```bash
curl http://localhost:8000/health

# Expected response:
{
  "status": "healthy",
  "version": "1.0.0",
  "timestamp": "2024-03-31T12:00:00Z",
  "components": {
    "waf": "healthy",
    "redis": "healthy",
    "database": "healthy",
    "ml_model": "healthy"
  }
}
```

### Check API Documentation

Open in browser: http://localhost:8000/docs

You should see the Swagger UI with all API endpoints.

### Check Frontend

Open in browser: http://localhost:3000

You should see the login page.

### Check Database Connection

```bash
docker-compose exec postgres psql -U sentinel -d sentinelai -c "SELECT COUNT(*) FROM waf_rules;"

# Should show: count > 40
```

### Check Redis Connection

```bash
docker-compose exec redis redis-cli ping

# Should show: PONG
```

---

## 10. Access the Dashboard

### Login

1. Open http://localhost:3000
2. Login with:
   - **Username**: `admin`
   - **Password**: `admin123`

### Change Default Password (IMPORTANT!)

1. Go to **Settings** → **Account**
2. Click **Change Password**
3. Enter new secure password

### Dashboard Overview

| Section | Description |
|---------|-------------|
| **Metrics** | Total blocked, active blocks, requests/min |
| **Charts** | Attack distribution, hourly volume |
| **World Map** | Attack origins visualization |
| **Live Feed** | Real-time attack events |
| **OWASP Grid** | Compliance status |

---

## 11. Test the WAF

### Test Attack Detection

```bash
# SQL Injection - Should be BLOCKED
curl -s "http://localhost:8000/api/test?id=1' OR 1=1--" | jq

# Expected: 403 with WAF_BLOCKED code

# XSS Attack - Should be BLOCKED
curl -s "http://localhost:8000/api/test?q=<script>alert(1)</script>" | jq

# Path Traversal - Should be BLOCKED
curl -s "http://localhost:8000/../../etc/passwd" | jq

# Command Injection - Should be BLOCKED
curl -s "http://localhost:8000/api/test?cmd=;cat /etc/passwd" | jq

# Honeypot - Should be BLOCKED + CRITICAL alert
curl -s "http://localhost:8000/.env" | jq
curl -s "http://localhost:8000/wp-admin" | jq
```

### Test Normal Requests

```bash
# Normal request - Should PASS
curl -s "http://localhost:8000/api/test?q=hello" | jq

# Health check - Should PASS
curl -s "http://localhost:8000/health" | jq
```

### Check Logs in Dashboard

1. Go to **Logs** page
2. You should see the blocked requests
3. Click **Explain** button for AI analysis

### Check Telegram Alerts

If configured, you should receive alerts for CRITICAL events (honeypot hits).

---

## 12. Production Deployment

### Free Deployment Options

#### Option A: Local Server / Home Network

Run SentinelAI on your own machine with ngrok for external access.

```bash
# 1. Start services
cd docker && docker-compose up -d

# 2. Expose via ngrok (free public HTTPS)
ngrok http 8000

# Your WAF is now accessible at: https://abc123.ngrok-free.app
```

#### Option B: Free Cloud VPS (Oracle Cloud Free Tier)

Oracle Cloud offers **always-free** VMs:
- 2 AMD VMs with 1GB RAM each, OR
- 4 ARM VMs with 24GB RAM total

1. Sign up at [cloud.oracle.com](https://cloud.oracle.com) (credit card for verification only, never charged)
2. Create a free-tier compute instance (Ubuntu)
3. SSH into your instance from Mac:

```bash
# SSH from your Mac to the cloud VM
ssh -i ~/.ssh/your-key ubuntu@<your-instance-ip>
```

<details>
<summary>Commands to run on the cloud VM (click to expand)</summary>

```bash
# Install Docker on the VM
sudo apt update && sudo apt install docker.io docker-compose -y
sudo usermod -aG docker $USER

# Clone and run SentinelAI
git clone https://github.com/yourusername/SentinelAI.git
cd SentinelAI/docker
docker-compose up -d

# Access via instance public IP + ngrok for HTTPS
```
</details>

#### Option C: Railway.app (Free Tier)

```bash
# 1. Sign up at railway.app
# 2. Connect your GitHub repo
# 3. Railway auto-deploys from Dockerfile
# Free tier: $5 credit/month (enough for small projects)
```

#### Option D: Render.com (Free Tier)

```bash
# 1. Sign up at render.com
# 2. Create new Web Service from GitHub
# 3. Select Docker for build
# Free tier: 750 hours/month
```

### Free HTTPS Without a Domain

| Method | How | Limitations |
|--------|-----|-------------|
| **ngrok** | `ngrok http 8000` | URL changes on restart (free tier) |
| **Cloudflare Tunnel** | `cloudflared tunnel` | Requires Cloudflare account (free) |
| **localhost.run** | `ssh -R 80:localhost:8000 nokey@localhost.run` | No signup needed |

### Security Checklist

- [ ] Changed all default passwords
- [ ] Set `WAF_MODE=BLOCK`
- [ ] Set `DEBUG=false`
- [ ] Configured alerting channels (Telegram/Email/Slack)
- [ ] Tested detection rules
- [ ] Trained ML models
- [ ] Set up log rotation
- [ ] Configured backups

### Production docker-compose Override

Create `docker-compose.prod.yml`:

```yaml
version: '3.8'

services:
  backend:
    restart: always
    environment:
      - WAF_MODE=BLOCK
      - DEBUG=false
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 4G

  frontend:
    restart: always

  nginx:
    restart: always
    ports:
      - "80:80"
      - "443:443"

  postgres:
    restart: always
    volumes:
      - postgres_data:/var/lib/postgresql/data

  redis:
    restart: always

volumes:
  postgres_data:
```

Run with:
```bash
docker-compose -f docker-compose.yml -f docker-compose.prod.yml up -d
```

### Backup Strategy

```bash
# Backup database
docker-compose exec postgres pg_dump -U sentinel sentinelai > backup-$(date +%Y%m%d).sql

# Backup Redis
docker-compose exec redis redis-cli BGSAVE

# Restore database
cat backup-20240331.sql | docker-compose exec -T postgres psql -U sentinel sentinelai
```

### Monitoring

Set up Prometheus + Grafana for monitoring:

```yaml
# Add to docker-compose.yml
prometheus:
  image: prom/prometheus
  ports:
    - "9090:9090"
  volumes:
    - ./prometheus.yml:/etc/prometheus/prometheus.yml

grafana:
  image: grafana/grafana
  ports:
    - "3001:3000"
  environment:
    - GF_SECURITY_ADMIN_PASSWORD=admin
```

---

## 🎉 Setup Complete!

You now have a fully functional SentinelAI WAF running.

### Quick Reference

| Service | Local URL | With ngrok |
|---------|-----------|------------|
| Dashboard | http://localhost:3000 | https://your-url.ngrok-free.app |
| API | http://localhost:8000 | https://your-url.ngrok-free.app/api |
| API Docs | http://localhost:8000/docs | https://your-url.ngrok-free.app/docs |
| DVWA | http://localhost:8080 | (Don't expose test targets!) |

### Free Services Summary

| Service | Free Tier | Used For |
|---------|-----------|----------|
| [Groq](https://console.groq.com) | Generous free tier | AI attack explanations |
| [AbuseIPDB](https://abuseipdb.com) | 1,000 checks/day | Threat intelligence |
| [VirusTotal](https://virustotal.com) | 500 requests/day | URL/file scanning |
| [ngrok](https://ngrok.com) | 1 tunnel, 20 conn/min | Public HTTPS access |
| [Oracle Cloud](https://cloud.oracle.com) | Always free VMs | Free hosting |
| [Telegram](https://telegram.org) | Unlimited | Alert notifications |

### Next Steps

1. **Tune Rules**: Review and adjust detection rules for your environment
2. **Train Models**: Collect real traffic data and retrain ML models
3. **Configure Alerts**: Set up alerting thresholds
4. **Generate Reports**: Test PDF report generation
5. **Load Test**: Verify performance under load

### Need Help?

- Check [README.md](README.md) for detailed documentation
- Review [Troubleshooting](#troubleshooting) section
- Open an issue on GitHub

---

<p align="center">
  <strong>Happy protecting! 🛡️</strong>
</p>
