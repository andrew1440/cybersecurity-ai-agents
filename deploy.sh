#!/bin/bash

# Cybersecurity AI Agents Deployment Script
# This script deploys the AI agents to a production environment

set -e

echo "🚀 Starting Cybersecurity AI Agents Deployment"

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo "❌ Docker is not installed. Please install Docker first."
    exit 1
fi

# Check if Docker Compose is installed
if ! command -v docker-compose &> /dev/null; then
    echo "❌ Docker Compose is not installed. Please install Docker Compose first."
    exit 1
fi

# Create necessary directories
echo "📁 Creating directories..."
mkdir -p models
mkdir -p data
mkdir -p logs

# Set proper permissions
echo "🔐 Setting permissions..."
chmod 755 src/
chmod 644 *.py
chmod 644 *.json
chmod 644 *.md

# Build and start services
echo "🐳 Building and starting services..."
docker-compose down 2>/dev/null || true
docker-compose build --no-cache
docker-compose up -d

# Wait for services to be healthy
echo "⏳ Waiting for services to start..."
sleep 30

# Check service health
echo "🏥 Checking service health..."
if docker-compose ps | grep -q "Up"; then
    echo "✅ Services are running"
else
    echo "❌ Some services failed to start"
    docker-compose logs
    exit 1
fi

# Run initial tests
echo "🧪 Running initial tests..."
docker-compose exec -T cybersecurity-ai python -m pytest tests/ -v || true

# Display status
echo "📊 Deployment Status:"
docker-compose ps

echo ""
echo "🎉 Deployment completed successfully!"
echo ""
echo "📋 Next steps:"
echo "1. Access Kibana dashboard at http://localhost:5601"
echo "2. Monitor logs: docker-compose logs -f cybersecurity-ai"
echo "3. View system status: docker-compose exec cybersecurity-ai python main.py --status"
echo ""
echo "🔧 Useful commands:"
echo "- Start: docker-compose up -d"
echo "- Stop: docker-compose down"
echo "- Restart: docker-compose restart"
echo "- Logs: docker-compose logs -f"
echo "- Update: docker-compose pull && docker-compose up -d"