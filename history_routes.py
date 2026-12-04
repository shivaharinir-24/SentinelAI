from flask import Blueprint, jsonify, request

from logger_config import get_logger

from database_operations import (
    get_security_report,
    get_all_security_reports,
    get_security_statistics
)

from historical_analytics import (
    get_historical_analytics
)


# ==================================================
# BLUEPRINT CONFIGURATION
# ==================================================

logger = get_logger(__name__)

history_blueprint = Blueprint(
    "history",
    __name__,
    url_prefix="/api"
)


# ==================================================
# GET ALL HISTORICAL SECURITY REPORTS
# ==================================================

@history_blueprint.route(
    "/reports",
    methods=["GET"]
)
def retrieve_security_reports():

    logger.info(
        "Historical reports requested"
    )

    try:

        limit = int(
            request.args.get("limit", "100")
        )

        offset = int(
            request.args.get("offset", "0")
        )

        risk_level = request.args.get(
            "risk_level"
        )

        username = request.args.get(
            "username"
        )

        # VALIDATE LIMIT

        if not 1 <= limit <= 500:

            raise ValueError(
                "Limit must be between 1 and 500."
            )

        # VALIDATE OFFSET

        if not 0 <= offset <= 9223372036854775807:

            raise ValueError(
                "Offset must be a valid non-negative integer."
            )

        # VALIDATE RISK LEVEL

        if risk_level is not None:

            if risk_level not in [
                "Low",
                "Medium",
                "High"
            ]:

                raise ValueError(
                    "Risk level must be Low, Medium or High."
                )

        # VALIDATE USERNAME

        if username is not None:

            username = username.strip()

            if not username or len(username) > 100:

                raise ValueError(
                    "Invalid username filter."
                )

        # RETRIEVE REPORTS

        reports = get_all_security_reports(

            limit=limit,

            offset=offset,

            risk_level=risk_level,

            username=username

        )

        logger.info(
            "Retrieved %d historical reports",
            len(reports)
        )

        return jsonify({

            "status": "success",

            "count": len(reports),

            "pagination": {

                "limit": limit,

                "offset": offset

            },

            "filters": {

                "risk_level": risk_level,

                "username": username

            },

            "reports": reports

        }), 200

    except ValueError as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 400

    except Exception as error:

        logger.error(
            "Historical report retrieval failed: %s",
            type(error).__name__
        )

        return jsonify({

            "status": "error",

            "message": "Unable to retrieve security reports"

        }), 500


# ==================================================
# GET INDIVIDUAL SECURITY REPORT
# ==================================================

@history_blueprint.route(
    "/reports/<int:report_id>",
    methods=["GET"]
)
def retrieve_individual_report(report_id):

    logger.info(
        "Security report requested: ID %s",
        report_id
    )

    try:

        if not 1 <= report_id <= 9223372036854775807:

            return jsonify({

                "status": "error",

                "message": "Invalid report ID"

            }), 400

        report = get_security_report(
            report_id
        )

        if report is None:

            return jsonify({

                "status": "error",

                "message": "Security report not found"

            }), 404

        return jsonify({

            "status": "success",

            "report": report

        }), 200

    except Exception as error:

        logger.error(
            "Individual report retrieval failed: %s",
            type(error).__name__
        )

        return jsonify({

            "status": "error",

            "message": "Unable to retrieve security report"

        }), 500


# ==================================================
# GET HISTORICAL SECURITY STATISTICS
# ==================================================

@history_blueprint.route(
    "/statistics",
    methods=["GET"]
)
def retrieve_security_statistics():

    logger.info(
        "Historical security statistics requested"
    )

    try:

        statistics = get_security_statistics()

        return jsonify({

            "status": "success",

            "statistics": statistics

        }), 200

    except Exception as error:

        logger.error(
            "Statistics retrieval failed: %s",
            type(error).__name__
        )

        return jsonify({

            "status": "error",

            "message": "Unable to retrieve security statistics"

        }), 500


# ==================================================
# GET HISTORICAL SECURITY ANALYTICS
# ==================================================

@history_blueprint.route(
    "/analytics",
    methods=["GET"]
)
def retrieve_historical_analytics():

    logger.info(
        "Historical security analytics requested"
    )

    # ----------------------------------------------
    # VALIDATE QUERY PARAMETERS
    # ----------------------------------------------

    try:

        days = int(
            request.args.get("days", "30")
        )

        limit = int(
            request.args.get("limit", "10")
        )

        if not 1 <= days <= 365:

            raise ValueError(
                "Days must be between 1 and 365."
            )

        if not 1 <= limit <= 100:

            raise ValueError(
                "Limit must be between 1 and 100."
            )

    except ValueError as error:

        return jsonify({

            "status": "error",

            "message": str(error)

        }), 400

    # ----------------------------------------------
    # GENERATE HISTORICAL ANALYTICS
    # ----------------------------------------------

    try:

        statistics = get_security_statistics()

        analytics = get_historical_analytics(

            days=days,

            limit=limit

        )

        logger.info(
            "Historical analytics retrieved successfully"
        )

        return jsonify({

            "status": "success",

            "parameters": {

                "days": days,

                "limit": limit

            },

            "statistics": statistics,

            "analytics": analytics

        }), 200

    except Exception as error:

        logger.error(
            "Historical analytics retrieval failed: %s",
            type(error).__name__
        )

        return jsonify({

            "status": "error",

            "message": (
                "Unable to retrieve historical "
                "security analytics"
            )

        }), 500