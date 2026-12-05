
#!/usr/bin/env bash

set -Eeuo pipefail

trap 'echo "ERROR: Deployment failed at line $LINENO." >&2' ERR

REPO_URL="https://github.com/shivaharinir-24/SentinelAI.git"
APP_DIR="$HOME/SentinelAI"

echo "=========================================="
echo " SENTINELAI CLOUD DEPLOYMENT"
echo "=========================================="

# 1. Verify operating system

echo "[1/9] Verifying operating system..."

source /etc/os-release

if [[ "$ID" != "ubuntu" || "$VERSION_ID" != "24.04" ]]; then
    echo "Ubuntu 24.04 LTS is required."
    exit 1
fi

if [[ "$EUID" -eq 0 ]]; then
    echo "Run this script as the ubuntu user, not root."
    exit 1
fi

# 2. Install system dependencies

echo "[2/9] Installing system dependencies..."

sudo apt-get update

sudo apt-get install -y \
    ca-certificates \
    curl \
    git

# 3. Configure Docker repository

echo "[3/9] Configuring Docker repository..."

sudo install -m 0755 -d /etc/apt/keyrings

sudo curl -fsSL \
    https://download.docker.com/linux/ubuntu/gpg \
    -o /etc/apt/keyrings/docker.asc

sudo chmod a+r /etc/apt/keyrings/docker.asc

echo \
    "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt-get update

# 4. Install Docker

echo "[4/9] Installing Docker and Docker Compose..."

sudo apt-get install -y \
    docker-ce \
    docker-ce-cli \
    containerd.io \
    docker-buildx-plugin \
    docker-compose-plugin

sudo systemctl enable --now docker

sudo docker --version
sudo docker compose version

# 5. Clone SentinelAI

echo "[5/9] Retrieving SentinelAI repository..."

if [[ -d "$APP_DIR/.git" ]]; then
    git -C "$APP_DIR" pull --ff-only
elif [[ -e "$APP_DIR" ]]; then
    echo "Application directory already exists."
    exit 1
else
    git clone "$REPO_URL" "$APP_DIR"
fi

cd "$APP_DIR"

# 6. Configure environment variables

echo "[6/9] Configuring application environment..."

if [[ ! -f .env ]]; then

    read -r -s -p "Enter your OpenAI API key: " OPENAI_API_KEY
    echo

    if [[ -z "$OPENAI_API_KEY" ]]; then
        echo "OpenAI API key cannot be empty."
        exit 1
    fi

    umask 077

    cat > .env <<EOF
OPENAI_API_KEY=$OPENAI_API_KEY
SENTINELAI_API_HOST=0.0.0.0
SENTINELAI_API_PORT=5000
SENTINELAI_API_URL=http://backend:5000
EOF

    unset OPENAI_API_KEY

fi

chmod 600 .env

sudo docker compose config --quiet

# 7. Build Docker images

echo "[7/9] Building SentinelAI containers..."

sudo docker compose build

# 8. Initialize RAG vector database

echo "[8/9] Initializing cybersecurity knowledge base..."

sudo docker compose run --rm --no-deps \
    backend python build_vector_store.py

# 9. Start application

echo "[9/9] Starting SentinelAI services..."

sudo docker compose up -d --wait --wait-timeout 300

sudo docker compose ps

echo "Verifying frontend health..."

curl --fail --silent --show-error \
    http://127.0.0.1:8501/_stcore/health

echo
echo "=========================================="
echo " SENTINELAI DEPLOYMENT SUCCESSFUL"
echo "=========================================="
echo "Application: SentinelAI 2.0"
echo "Frontend: 127.0.0.1:8501"
echo "Access method: SSH tunnel"
echo "=========================================="
