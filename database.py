import sqlite3

from pathlib import Path
from contextlib import closing
from logger_config import get_logger


# ==================================================
# LOGGER CONFIGURATION
# ==================================================

logger = get_logger(__name__)


# ==================================================
# DATABASE CONFIGURATION
# ==================================================

BASE_DIR = Path(__file__).resolve().parent

DATABASE_DIR = BASE_DIR / "database"

DATABASE_PATH = DATABASE_DIR / "sentinelai.db"


# ==================================================
# DATABASE CONNECTION
# ==================================================

def get_database_connection():

    DATABASE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    connection.execute(
        "PRAGMA foreign_keys = ON"
    )

    return connection


# ==================================================
# DATABASE INITIALIZATION
# ==================================================

def initialize_database():

    with closing(get_database_connection()) as connection:

        with connection:

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS security_reports (

                    id INTEGER PRIMARY KEY AUTOINCREMENT,

                    username TEXT NOT NULL,

                    failed_attempts INTEGER NOT NULL
                        CHECK (failed_attempts >= 0),

                    initial_threat_level TEXT NOT NULL
                        CHECK (
                            initial_threat_level IN (
                                'Low', 'Medium', 'High'
                            )
                        ),

                    ai_risk_level TEXT NOT NULL
                        CHECK (
                            ai_risk_level IN (
                                'Low', 'Medium', 'High'
                            )
                        ),

                    attack_type TEXT NOT NULL,

                    explanation TEXT NOT NULL,

                    recommendation TEXT NOT NULL,

                    escalation_required INTEGER
                        CHECK (
                            escalation_required IN (0, 1)
                        ),

                    retrieved_sources TEXT NOT NULL,

                    created_at TEXT NOT NULL DEFAULT (
                        strftime(
                            '%Y-%m-%dT%H:%M:%fZ',
                            'now'
                        )
                    )

                )
                """
            )

            # USERNAME INDEX

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_security_reports_username
                ON security_reports(username)
                """
            )

            # RISK LEVEL INDEX

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_security_reports_risk
                ON security_reports(ai_risk_level)
                """
            )

            # TIMESTAMP INDEX

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_security_reports_created_at
                ON security_reports(created_at)
                """
            )

    logger.info(
        "SentinelAI database initialized successfully"
    )


# ==================================================
# DATABASE INFORMATION
# ==================================================

def get_database_information():

    with closing(get_database_connection()) as connection:

        tables = connection.execute(
            """
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
            AND name NOT LIKE 'sqlite_%'
            """
        ).fetchall()

        report_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM security_reports
            """
        ).fetchone()[0]

    return {
        "database_path": str(DATABASE_PATH),
        "database_exists": DATABASE_PATH.exists(),
        "sqlite_version": sqlite3.sqlite_version,
        "tables": [table["name"] for table in tables],
        "total_reports": report_count
    }


# ==================================================
# STANDALONE DATABASE TEST
# ==================================================

if __name__ == "__main__":

    initialize_database()

    information = get_database_information()

    print("\n" + "=" * 55)

    print("SENTINELAI DATABASE INFORMATION")

    print("=" * 55)

    for key, value in information.items():

        print(f"{key}: {value}")

    print("=" * 55)

    print("DATABASE INITIALIZATION SUCCESSFUL")