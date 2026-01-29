#!/bin/bash
# =============================================================================
# Agentic SOC Platform - Deployment Script
# =============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
DOCKER_DIR="$PROJECT_ROOT/docker"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Logging functions
log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_success() { echo -e "${GREEN}[SUCCESS]${NC} $1"; }
log_warning() { echo -e "${YELLOW}[WARNING]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

# Usage
usage() {
    cat << EOF
Agentic SOC Platform - Deployment Script

Usage: $0 <command> [options]

Commands:
    start           Start all services
    stop            Stop all services
    restart         Restart all services
    status          Show service status
    logs            Show service logs
    build           Build Docker images
    clean           Remove all containers and volumes
    init            Initialize the platform (first-time setup)
    backup          Backup databases
    restore         Restore from backup
    update          Pull latest images and restart
    shell           Open shell in API container
    db-shell        Open PostgreSQL shell
    health          Run health checks

Options:
    -d, --detach    Run in background (for start command)
    -f, --follow    Follow log output
    -s, --service   Specific service name
    -h, --help      Show this help message

Examples:
    $0 start -d              # Start all services in background
    $0 logs -f soc-api       # Follow API logs
    $0 status                # Show status of all services
    $0 backup                # Create database backup
EOF
}

# Check prerequisites
check_prerequisites() {
    log_info "Checking prerequisites..."
    
    if ! command -v docker &> /dev/null; then
        log_error "Docker is not installed. Please install Docker first."
        exit 1
    fi
    
    if ! command -v docker-compose &> /dev/null && ! docker compose version &> /dev/null; then
        log_error "Docker Compose is not installed. Please install Docker Compose first."
        exit 1
    fi
    
    # Check if docker daemon is running
    if ! docker info &> /dev/null; then
        log_error "Docker daemon is not running. Please start Docker."
        exit 1
    fi
    
    log_success "All prerequisites met."
}

# Get docker compose command
get_compose_cmd() {
    if docker compose version &> /dev/null 2>&1; then
        echo "docker compose"
    else
        echo "docker-compose"
    fi
}

COMPOSE_CMD=$(get_compose_cmd)

# Initialize environment
init_env() {
    log_info "Initializing environment..."
    
    ENV_FILE="$DOCKER_DIR/.env"
    
    if [ -f "$ENV_FILE" ]; then
        log_warning ".env file already exists. Skipping initialization."
        return
    fi
    
    cat > "$ENV_FILE" << EOF
# =============================================================================
# Agentic SOC Platform - Environment Configuration
# =============================================================================
# Generated on: $(date)

# Database
DB_PASSWORD=$(openssl rand -base64 32 | tr -d "=+/" | cut -c1-32)

# Application
SECRET_KEY=$(openssl rand -base64 48 | tr -d "=+/" | cut -c1-48)
API_KEY_HASH=

# CORS (comma-separated origins)
CORS_ORIGINS=http://localhost:3000,http://localhost:8080

# Monitoring
GRAFANA_USER=admin
GRAFANA_PASSWORD=$(openssl rand -base64 16 | tr -d "=+/" | cut -c1-16)
GRAFANA_ROOT_URL=http://localhost:3001

# Message Queue
RABBITMQ_USER=soc_user
RABBITMQ_PASSWORD=$(openssl rand -base64 16 | tr -d "=+/" | cut -c1-16)

# External Integrations (configure as needed)
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
MISP_URL=
MISP_API_KEY=
SLACK_WEBHOOK_URL=
PAGERDUTY_API_KEY=
PAGERDUTY_SERVICE_KEY=
PAGERDUTY_SECURITY_KEY=

# SMTP (for alerts)
SMTP_PASSWORD=
EOF

    chmod 600 "$ENV_FILE"
    log_success "Environment file created at $ENV_FILE"
    log_warning "Please review and update the configuration before starting."
}

# Generate SSL certificates (self-signed for development)
generate_ssl() {
    log_info "Generating SSL certificates..."
    
    SSL_DIR="$DOCKER_DIR/nginx/ssl"
    mkdir -p "$SSL_DIR"
    
    if [ -f "$SSL_DIR/fullchain.pem" ] && [ -f "$SSL_DIR/privkey.pem" ]; then
        log_warning "SSL certificates already exist. Skipping generation."
        return
    fi
    
    openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
        -keyout "$SSL_DIR/privkey.pem" \
        -out "$SSL_DIR/fullchain.pem" \
        -subj "/C=US/ST=State/L=City/O=Organization/CN=agentic-soc.local" \
        2>/dev/null
    
    log_success "Self-signed SSL certificates generated."
    log_warning "For production, replace with proper certificates."
}

# Start services
cmd_start() {
    local detach=""
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -d|--detach) detach="-d"; shift ;;
            *) shift ;;
        esac
    done
    
    check_prerequisites
    
    if [ ! -f "$DOCKER_DIR/.env" ]; then
        log_error "Environment not initialized. Run '$0 init' first."
        exit 1
    fi
    
    log_info "Starting Agentic SOC Platform..."
    
    cd "$DOCKER_DIR"
    $COMPOSE_CMD up $detach --build
    
    if [ -n "$detach" ]; then
        log_success "Services started in background."
        log_info "API available at: http://localhost:8000"
        log_info "Grafana available at: http://localhost:3001"
        log_info "Kibana available at: http://localhost:5601"
    fi
}

# Stop services
cmd_stop() {
    log_info "Stopping services..."
    cd "$DOCKER_DIR"
    $COMPOSE_CMD down
    log_success "Services stopped."
}

# Restart services
cmd_restart() {
    cmd_stop
    cmd_start "$@"
}

# Show status
cmd_status() {
    log_info "Service Status:"
    cd "$DOCKER_DIR"
    $COMPOSE_CMD ps
}

# Show logs
cmd_logs() {
    local follow=""
    local service=""
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -f|--follow) follow="-f"; shift ;;
            -s|--service) service="$2"; shift 2 ;;
            *) service="$1"; shift ;;
        esac
    done
    
    cd "$DOCKER_DIR"
    $COMPOSE_CMD logs $follow $service
}

# Build images
cmd_build() {
    log_info "Building Docker images..."
    cd "$DOCKER_DIR"
    $COMPOSE_CMD build --no-cache
    log_success "Images built successfully."
}

# Clean up
cmd_clean() {
    log_warning "This will remove all containers, volumes, and data!"
    read -p "Are you sure? (y/N): " confirm
    
    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        log_info "Cancelled."
        exit 0
    fi
    
    log_info "Cleaning up..."
    cd "$DOCKER_DIR"
    $COMPOSE_CMD down -v --remove-orphans
    docker system prune -f
    log_success "Cleanup complete."
}

# Initialize
cmd_init() {
    log_info "Initializing Agentic SOC Platform..."
    
    check_prerequisites
    init_env
    generate_ssl
    
    # Create necessary directories
    mkdir -p "$DOCKER_DIR/monitoring/grafana/dashboards"
    
    log_success "Initialization complete!"
    log_info "Next steps:"
    echo "  1. Review configuration: $DOCKER_DIR/.env"
    echo "  2. Start the platform: $0 start -d"
    echo "  3. Access the API: http://localhost:8000"
}

# Backup databases
cmd_backup() {
    local backup_dir="$PROJECT_ROOT/backups"
    local timestamp=$(date +%Y%m%d_%H%M%S)
    
    mkdir -p "$backup_dir"
    
    log_info "Creating backup..."
    
    # PostgreSQL backup
    cd "$DOCKER_DIR"
    $COMPOSE_CMD exec -T postgres pg_dump -U soc_user agentic_soc > "$backup_dir/postgres_${timestamp}.sql"
    
    # Compress
    gzip "$backup_dir/postgres_${timestamp}.sql"
    
    log_success "Backup created: $backup_dir/postgres_${timestamp}.sql.gz"
}

# Restore from backup
cmd_restore() {
    local backup_file="$1"
    
    if [ -z "$backup_file" ]; then
        log_error "Usage: $0 restore <backup_file>"
        exit 1
    fi
    
    if [ ! -f "$backup_file" ]; then
        log_error "Backup file not found: $backup_file"
        exit 1
    fi
    
    log_warning "This will overwrite the current database!"
    read -p "Are you sure? (y/N): " confirm
    
    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        log_info "Cancelled."
        exit 0
    fi
    
    log_info "Restoring from backup..."
    
    cd "$DOCKER_DIR"
    
    if [[ "$backup_file" == *.gz ]]; then
        gunzip -c "$backup_file" | $COMPOSE_CMD exec -T postgres psql -U soc_user agentic_soc
    else
        cat "$backup_file" | $COMPOSE_CMD exec -T postgres psql -U soc_user agentic_soc
    fi
    
    log_success "Restore complete."
}

# Update
cmd_update() {
    log_info "Updating Agentic SOC Platform..."
    
    cd "$DOCKER_DIR"
    $COMPOSE_CMD pull
    $COMPOSE_CMD up -d --build
    
    log_success "Update complete."
}

# Shell access
cmd_shell() {
    cd "$DOCKER_DIR"
    $COMPOSE_CMD exec soc-api /bin/bash
}

# Database shell
cmd_db_shell() {
    cd "$DOCKER_DIR"
    $COMPOSE_CMD exec postgres psql -U soc_user agentic_soc
}

# Health check
cmd_health() {
    log_info "Running health checks..."
    
    # API health
    if curl -sf http://localhost:8000/health > /dev/null 2>&1; then
        log_success "API: Healthy"
    else
        log_error "API: Unhealthy or unreachable"
    fi
    
    # PostgreSQL
    cd "$DOCKER_DIR"
    if $COMPOSE_CMD exec -T postgres pg_isready -U soc_user > /dev/null 2>&1; then
        log_success "PostgreSQL: Healthy"
    else
        log_error "PostgreSQL: Unhealthy"
    fi
    
    # Redis
    if $COMPOSE_CMD exec -T redis redis-cli ping > /dev/null 2>&1; then
        log_success "Redis: Healthy"
    else
        log_error "Redis: Unhealthy"
    fi
    
    # Elasticsearch
    if curl -sf http://localhost:9200/_cluster/health > /dev/null 2>&1; then
        log_success "Elasticsearch: Healthy"
    else
        log_error "Elasticsearch: Unhealthy or unreachable"
    fi
}

# Main
main() {
    case "${1:-}" in
        start)      shift; cmd_start "$@" ;;
        stop)       cmd_stop ;;
        restart)    shift; cmd_restart "$@" ;;
        status)     cmd_status ;;
        logs)       shift; cmd_logs "$@" ;;
        build)      cmd_build ;;
        clean)      cmd_clean ;;
        init)       cmd_init ;;
        backup)     cmd_backup ;;
        restore)    shift; cmd_restore "$@" ;;
        update)     cmd_update ;;
        shell)      cmd_shell ;;
        db-shell)   cmd_db_shell ;;
        health)     cmd_health ;;
        -h|--help)  usage ;;
        *)          usage; exit 1 ;;
    esac
}

main "$@"
