import json

from contextlib import closing

from database import get_database_connection
from security_models import UnifiedSecurityReport
from logger_config import get_logger


logger = get_logger(__name__)


# ==================================================
# CONVERT DATABASE ROW TO SECURITY REPORT
# ==================================================

def convert_row_to_report(row):

    if row is None:
        return None

    escalation = row["escalation_required"]

    return {
        "id": row["id"],
        "username": row["username"],
        "failed_attempts": row["failed_attempts"],
        "threat_level": row["initial_threat_level"],

        "ai_analysis": {
            "risk_level": row["ai_risk_level"],
            "attack_type": row["attack_type"],
            "explanation": row["explanation"],
            "recommendation": row["recommendation"],
            "retrieved_sources": json.loads(
                row["retrieved_sources"]
            )
        },

        "escalation_required": (
            bool(escalation)
            if escalation is not None
            else None
        ),

        "created_at": row["created_at"]
    }


# ==================================================
# CREATE — SAVE SECURITY REPORT
# ==================================================

def save_security_report(report):

    validated_report = UnifiedSecurityReport.model_validate(
        report
    )

    report = validated_report.model_dump(mode="json")

    analysis = report["ai_analysis"]

    escalation = report["escalation_required"]

    escalation_value = (
        int(escalation)
        if escalation is not None
        else None
    )

    retrieved_sources = json.dumps(
        analysis["retrieved_sources"],
        ensure_ascii=False
    )

    with closing(get_database_connection()) as connection:

        with connection:

            cursor = connection.execute(
                """
                INSERT INTO security_reports (

                    username,
                    failed_attempts,
                    initial_threat_level,
                    ai_risk_level,
                    attack_type,
                    explanation,
                    recommendation,
                    escalation_required,
                    retrieved_sources

                )

                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report["username"],
                    report["failed_attempts"],
                    report["threat_level"],
                    analysis["risk_level"],
                    analysis["attack_type"],
                    analysis["explanation"],
                    analysis["recommendation"],
                    escalation_value,
                    retrieved_sources
                )
            )

            report_id = cursor.lastrowid

    logger.info(
        "Security report saved with ID: %s",
        report_id
    )

    return report_id


# ==================================================
# READ — RETRIEVE SINGLE REPORT
# ==================================================

def get_security_report(report_id):

    with closing(get_database_connection()) as connection:

        row = connection.execute(
            """
            SELECT *
            FROM security_reports
            WHERE id = ?
            """,
            (report_id,)
        ).fetchone()

    return convert_row_to_report(row)


# ==================================================
# READ — RETRIEVE AND FILTER REPORTS
# ==================================================

def get_all_security_reports(
    limit=100,
    offset=0,
    risk_level=None,
    username=None
):

    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError(
            "Limit must be an integer between 1 and 500."
        )

    if type(offset) is not int or offset < 0:
        raise ValueError(
            "Offset must be a non-negative integer."
        )

    query = """
        SELECT *
        FROM security_reports
        WHERE 1 = 1
    """

    parameters = []

    # FILTER BY AI RISK LEVEL

    if risk_level is not None:

        if risk_level not in ["Low", "Medium", "High"]:

            raise ValueError("Invalid risk level.")

        query += " AND ai_risk_level = ?"

        parameters.append(risk_level)

    # FILTER BY USERNAME

    if username is not None:

        query += " AND username = ?"

        parameters.append(username)

    # SORT AND PAGINATE

    query += """
        ORDER BY created_at DESC, id DESC
        LIMIT ? OFFSET ?
    """

    parameters.extend([limit, offset])

    with closing(get_database_connection()) as connection:

        rows = connection.execute(
            query,
            parameters
        ).fetchall()

    return [
        convert_row_to_report(row)
        for row in rows
    ]


# ==================================================
# HISTORICAL SECURITY STATISTICS
# ==================================================

def get_security_statistics():

    with closing(get_database_connection()) as connection:

        row = connection.execute(
            """
            SELECT

                COUNT(*) AS total_reports,

                COALESCE(
                    SUM(failed_attempts), 0
                ) AS total_failed_attempts,

                COALESCE(
                    SUM(
                        CASE
                            WHEN ai_risk_level = 'High'
                            THEN 1 ELSE 0
                        END
                    ), 0
                ) AS high_risk_reports,

                COALESCE(
                    SUM(
                        CASE
                            WHEN ai_risk_level = 'Medium'
                            THEN 1 ELSE 0
                        END
                    ), 0
                ) AS medium_risk_reports,

                COALESCE(
                    SUM(
                        CASE
                            WHEN ai_risk_level = 'Low'
                            THEN 1 ELSE 0
                        END
                    ), 0
                ) AS low_risk_reports,

                COALESCE(
                    SUM(
                        CASE
                            WHEN escalation_required = 1
                            THEN 1 ELSE 0
                        END
                    ), 0
                ) AS escalation_required,

                COUNT(DISTINCT username)
                    AS unique_users

            FROM security_reports
            """
        ).fetchone()

    return dict(row)


# ==================================================
# DELETE — REMOVE SECURITY REPORT
# ==================================================

def delete_security_report(report_id):

    with closing(get_database_connection()) as connection:

        with connection:

            cursor = connection.execute(
                """
                DELETE FROM security_reports
                WHERE id = ?
                """,
                (report_id,)
            )

            deleted = cursor.rowcount > 0

    if deleted:

        logger.info(
            "Security report deleted: %s",
            report_id
        )

    return deleted