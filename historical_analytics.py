from contextlib import closing

from database import get_database_connection
from logger_config import get_logger


# ==================================================
# LOGGER CONFIGURATION
# ==================================================

logger = get_logger(__name__)


# ==================================================
# AI RISK DISTRIBUTION
# ==================================================

def get_risk_distribution():

    with closing(get_database_connection()) as connection:

        rows = connection.execute(
            """
            SELECT

                ai_risk_level AS risk_level,

                COUNT(*) AS report_count

            FROM security_reports

            GROUP BY ai_risk_level
            """
        ).fetchall()

    distribution = {
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for row in rows:

        distribution[row["risk_level"]] = (
            row["report_count"]
        )

    return [

        {
            "risk_level": risk_level,
            "report_count": count
        }

        for risk_level, count in distribution.items()

    ]


# ==================================================
# ESCALATION DISTRIBUTION
# ==================================================

def get_escalation_distribution():

    with closing(get_database_connection()) as connection:

        rows = connection.execute(
            """
            SELECT

                CASE

                    WHEN escalation_required = 1
                    THEN 'Human Review Required'

                    WHEN escalation_required = 0
                    THEN 'Standard Handling'

                    ELSE 'Unknown'

                END AS escalation_status,

                COUNT(*) AS report_count

            FROM security_reports

            GROUP BY escalation_status
            """
        ).fetchall()

    distribution = {

        "Human Review Required": 0,

        "Standard Handling": 0,

        "Unknown": 0

    }

    for row in rows:

        distribution[row["escalation_status"]] = (
            row["report_count"]
        )

    return [

        {
            "escalation_status": status,
            "report_count": count
        }

        for status, count in distribution.items()

    ]


# ==================================================
# TOP USERS BY FAILED LOGIN ATTEMPTS
# ==================================================

def get_top_risk_users(limit=10):

    if type(limit) is not int or not 1 <= limit <= 100:

        raise ValueError(
            "Limit must be between 1 and 100."
        )

    with closing(get_database_connection()) as connection:

        rows = connection.execute(
            """
            SELECT

                username,

                COUNT(*) AS total_reports,

                SUM(failed_attempts)
                    AS total_failed_attempts,

                SUM(

                    CASE

                        WHEN ai_risk_level = 'High'
                        THEN 1

                        ELSE 0

                    END

                ) AS high_risk_reports,

                SUM(

                    CASE

                        WHEN escalation_required = 1
                        THEN 1

                        ELSE 0

                    END

                ) AS escalation_count

            FROM security_reports

            GROUP BY username

            ORDER BY

                total_failed_attempts DESC,

                high_risk_reports DESC,

                username ASC

            LIMIT ?
            """,
            (limit,)
        ).fetchall()

    return [
        dict(row)
        for row in rows
    ]


# ==================================================
# DAILY SECURITY EVENT TRENDS
# ==================================================

def get_daily_security_trends(days=30):

    if type(days) is not int or not 1 <= days <= 365:

        raise ValueError(
            "Days must be between 1 and 365."
        )

    date_modifier = f"-{days - 1} days"

    with closing(get_database_connection()) as connection:

        rows = connection.execute(
            """
            WITH RECURSIVE calendar(report_date) AS (

                SELECT DATE('now', ?)

                UNION ALL

                SELECT DATE(report_date, '+1 day')

                FROM calendar

                WHERE report_date < DATE('now')

            ),

            daily_reports AS (

                SELECT

                    DATE(created_at) AS report_date,

                    COUNT(*) AS total_reports,

                    SUM(failed_attempts)
                        AS total_failed_attempts,

                    SUM(

                        CASE

                            WHEN ai_risk_level = 'High'
                            THEN 1

                            ELSE 0

                        END

                    ) AS high_risk_reports,

                    SUM(

                        CASE

                            WHEN escalation_required = 1
                            THEN 1

                            ELSE 0

                        END

                    ) AS escalation_count

                FROM security_reports

                WHERE created_at >= DATE('now', ?)

                GROUP BY DATE(created_at)

            )

            SELECT

                calendar.report_date,

                COALESCE(
                    daily_reports.total_reports, 0
                ) AS total_reports,

                COALESCE(
                    daily_reports.total_failed_attempts, 0
                ) AS total_failed_attempts,

                COALESCE(
                    daily_reports.high_risk_reports, 0
                ) AS high_risk_reports,

                COALESCE(
                    daily_reports.escalation_count, 0
                ) AS escalation_count

            FROM calendar

            LEFT JOIN daily_reports

                ON calendar.report_date =
                   daily_reports.report_date

            ORDER BY calendar.report_date ASC
            """,
            (date_modifier, date_modifier)
        ).fetchall()

    return [
        dict(row)
        for row in rows
    ]


# ==================================================
# SUSPECTED ATTACK TYPE DISTRIBUTION
# ==================================================

def get_attack_distribution(limit=10):

    if type(limit) is not int or not 1 <= limit <= 100:

        raise ValueError(
            "Limit must be between 1 and 100."
        )

    with closing(get_database_connection()) as connection:

        rows = connection.execute(
            """
            SELECT

                attack_type,

                COUNT(*) AS report_count

            FROM security_reports

            GROUP BY attack_type

            ORDER BY

                report_count DESC,

                attack_type ASC

            LIMIT ?
            """,
            (limit,)
        ).fetchall()

    return [
        dict(row)
        for row in rows
    ]


# ==================================================
# COMPLETE HISTORICAL ANALYTICS
# ==================================================

def get_historical_analytics(days=30, limit=10):

    analytics = {

        "trend_period_days": days,

        "risk_distribution": (
            get_risk_distribution()
        ),

        "escalation_distribution": (
            get_escalation_distribution()
        ),

        "top_risk_users": (
            get_top_risk_users(limit)
        ),

        "daily_security_trends": (
            get_daily_security_trends(days)
        ),

        "attack_distribution": (
            get_attack_distribution(limit)
        )

    }

    logger.info(
        "Historical security analytics generated"
    )

    return analytics


# ==================================================
# STANDALONE TEST
# ==================================================

if __name__ == "__main__":

    import json

    analytics = get_historical_analytics(
        days=7,
        limit=10
    )

    print("\n" + "=" * 60)

    print("SENTINELAI HISTORICAL SECURITY ANALYTICS")

    print("=" * 60)

    print(
        json.dumps(
            analytics,
            indent=4,
            ensure_ascii=False
        )
    )

    print("=" * 60)

    print("HISTORICAL ANALYTICS GENERATED SUCCESSFULLY")