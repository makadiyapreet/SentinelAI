#!/bin/bash
# SentinelAI - Quick Commands Reference
# =====================================
# chmod +x commands.sh 
# ./commands.sh
# Navigate to docker directory first
cd "$(dirname "$0")/docker"

case "$1" in
  start)
    echo "Starting SentinelAI..."
    docker-compose up -d
    echo "Done! Access points:"
    echo "  Dashboard: http://localhost:3000"
    echo "  API:       http://localhost:8000"
    echo "  API Docs:  http://localhost:8000/docs (if DEBUG=true)"
    ;;

  stop)
    echo "Stopping SentinelAI..."
    docker-compose down
    echo "Done!"
    ;;

  restart)
    echo "Restarting SentinelAI..."
    docker-compose restart
    ;;

  logs)
    docker-compose logs -f ${2:-backend}
    ;;

  status)
    docker-compose ps
    ;;

  train)
    echo "Training ML model..."
    docker-compose exec backend python -m ml_model.train
    docker-compose restart backend
    echo "Done!"
    ;;

  health)
    curl -s http://localhost:8000/health | python3 -m json.tool
    ;;

  shell)
    docker-compose exec backend bash
    ;;

  db)
    docker-compose exec postgres psql -U sentinel -d sentinelai
    ;;

  rebuild)
    echo "Rebuilding containers..."
    docker-compose down
    docker-compose build
    docker-compose up -d
    ;;

  clean)
    echo "Stopping and removing all data..."
    docker-compose down -v
    echo "Done! All data removed."
    ;;

  *)
    echo "SentinelAI Commands"
    echo "==================="
    echo ""
    echo "Usage: ./commands.sh [command]"
    echo ""
    echo "Commands:"
    echo "  start     - Start all services"
    echo "  stop      - Stop all services"
    echo "  restart   - Restart all services"
    echo "  logs      - View logs (default: backend, or specify: logs frontend)"
    echo "  status    - Show container status"
    echo "  train     - Train ML model"
    echo "  health    - Check API health"
    echo "  shell     - Open bash shell in backend container"
    echo "  db        - Open PostgreSQL shell"
    echo "  rebuild   - Rebuild and restart containers"
    echo "  clean     - Stop and remove all data (WARNING: destructive)"
    echo ""
    echo "Default credentials:"
    echo "  Dashboard: admin@sentinelai.local / admin123"
    echo ""
    ;;
esac
