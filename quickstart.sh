#!/bin/bash
# =============================================================================
# SentinelAI Quick Start Script
# =============================================================================
# This script sets up SentinelAI for first-time use.
# Run: chmod +x quickstart.sh && ./quickstart.sh
# =============================================================================

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}"
echo "╔═══════════════════════════════════════════════════════════════════════╗"
echo "║                                                                       ║"
echo "║   🛡️  SentinelAI - AI-Powered Web Application Firewall              ║"
echo "║                                                                       ║"
echo "║   Quick Start Setup Script                                            ║"
echo "║                                                                       ║"
echo "╚═══════════════════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Check prerequisites
echo -e "${YELLOW}Checking prerequisites...${NC}"

if ! command -v docker &> /dev/null; then
    echo -e "${RED}✗ Docker not found. Please install Docker first.${NC}"
    echo "  Visit: https://docs.docker.com/get-docker/"
    exit 1
fi
echo -e "${GREEN}✓ Docker found${NC}"

if ! command -v docker-compose &> /dev/null && ! docker compose version &> /dev/null; then
    echo -e "${RED}✗ Docker Compose not found. Please install Docker Compose.${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Docker Compose found${NC}"

# Check if .env exists
echo ""
echo -e "${YELLOW}Checking configuration...${NC}"

cd docker

if [ ! -f .env ]; then
    echo -e "${YELLOW}Creating .env file from template...${NC}"
    cp .env.example .env
    
    # Generate a random secret key
    SECRET_KEY=$(openssl rand -hex 32 2>/dev/null || head -c 64 /dev/urandom | xxd -p | head -c 64)
    
    # Update the .env file with generated key
    if [[ "$OSTYPE" == "darwin"* ]]; then
        sed -i '' "s/your-super-secret-key-change-in-production-minimum-32-chars/$SECRET_KEY/" .env
    else
        sed -i "s/your-super-secret-key-change-in-production-minimum-32-chars/$SECRET_KEY/" .env
    fi
    
    echo -e "${GREEN}✓ Generated new secret key${NC}"
    echo -e "${YELLOW}⚠ Please edit docker/.env to add your API keys for full functionality:${NC}"
    echo "  - GROQ_API_KEY (for AI explanations)"
    echo "  - ABUSEIPDB_API_KEY (for threat intelligence)"
    echo "  - TELEGRAM_BOT_TOKEN (for alerts)"
else
    echo -e "${GREEN}✓ .env file exists${NC}"
fi

# Create SSL directory if it doesn't exist
if [ ! -d ssl ]; then
    mkdir -p ssl
    echo -e "${GREEN}✓ Created SSL directory${NC}"
fi

# Check if SSL certificates exist
if [ ! -f ssl/cert.pem ] || [ ! -f ssl/key.pem ]; then
    echo -e "${YELLOW}Generating self-signed SSL certificates for development...${NC}"
    openssl req -x509 -newkey rsa:4096 \
        -keyout ssl/key.pem \
        -out ssl/cert.pem \
        -days 365 \
        -nodes \
        -subj "/C=US/ST=State/L=City/O=SentinelAI/CN=localhost" \
        2>/dev/null
    echo -e "${GREEN}✓ Generated SSL certificates${NC}"
else
    echo -e "${GREEN}✓ SSL certificates exist${NC}"
fi

cd ..

# Train ML models if they don't exist
echo ""
echo -e "${YELLOW}Checking ML models...${NC}"
if [ ! -f ml_model/model.joblib ]; then
    echo -e "${YELLOW}ML models not found. They will be trained on first start.${NC}"
    echo "  You can also train manually: docker-compose exec backend python -m ml_model.train"
else
    echo -e "${GREEN}✓ ML models found${NC}"
fi

# Start services
echo ""
echo -e "${YELLOW}Starting SentinelAI services...${NC}"
cd docker
docker-compose up -d --build

# Wait for services to be healthy
echo ""
echo -e "${YELLOW}Waiting for services to start...${NC}"

# Wait up to 60 seconds for backend to be healthy
for i in {1..60}; do
    if curl -s http://localhost:8000/health > /dev/null 2>&1; then
        break
    fi
    sleep 1
    echo -n "."
done
echo ""

# Check final status
echo ""
echo -e "${YELLOW}Checking service status...${NC}"
docker-compose ps

# Final message
echo ""
echo -e "${GREEN}╔═══════════════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║                                                                       ║${NC}"
echo -e "${GREEN}║   ✓ SentinelAI is now running!                                       ║${NC}"
echo -e "${GREEN}║                                                                       ║${NC}"
echo -e "${GREEN}║   Access Points:                                                      ║${NC}"
echo -e "${GREEN}║   • Dashboard:  ${BLUE}http://localhost:3000${GREEN}                              ║${NC}"
echo -e "${GREEN}║   • WAF API:    ${BLUE}http://localhost:8000${GREEN}                              ║${NC}"
echo -e "${GREEN}║   • API Docs:   ${BLUE}http://localhost:8000/docs${GREEN}                         ║${NC}"
echo -e "${GREEN}║   • DVWA Test:  ${BLUE}http://localhost:8080${GREEN}                              ║${NC}"
echo -e "${GREEN}║                                                                       ║${NC}"
echo -e "${GREEN}║   Default Login:                                                      ║${NC}"
echo -e "${GREEN}║   • Username: admin                                                   ║${NC}"
echo -e "${GREEN}║   • Password: admin123 (change immediately!)                          ║${NC}"
echo -e "${GREEN}║                                                                       ║${NC}"
echo -e "${GREEN}║   Test the WAF:                                                       ║${NC}"
echo -e "${GREEN}║   curl \"http://localhost:8000/api/test?id=1' OR 1=1--\"               ║${NC}"
echo -e "${GREEN}║                                                                       ║${NC}"
echo -e "${GREEN}║   Stop services:                                                      ║${NC}"
echo -e "${GREEN}║   cd docker && docker-compose down                                    ║${NC}"
echo -e "${GREEN}║                                                                       ║${NC}"
echo -e "${GREEN}╚═══════════════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${YELLOW}For full setup including API keys, see: SETUP.md${NC}"
echo ""
