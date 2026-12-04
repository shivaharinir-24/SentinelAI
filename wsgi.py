
from app import app
from database import initialize_database
from logger_config import get_logger


# ==================================================
# LOGGER INITIALIZATION
# ==================================================

logger = get_logger(__name__)


# ==================================================
# DATABASE INITIALIZATION
# ==================================================

initialize_database()


# ==================================================
# WSGI APPLICATION
# ==================================================

application = app


logger.info(
    "SentinelAI WSGI application initialized successfully"
)
