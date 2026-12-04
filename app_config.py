
import os

# Backend configuration
API_HOST = os.getenv(
    "SENTINELAI_API_HOST",
    "127.0.0.1"
)

API_PORT = int(
    os.getenv("SENTINELAI_API_PORT", "5000")
)

# Frontend configuration
API_BASE_URL = os.getenv(
    "SENTINELAI_API_URL",
    "http://127.0.0.1:5000"
).rstrip("/")
