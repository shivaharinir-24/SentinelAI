
from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

from logger_config import get_logger
from agent_graph import run_security_agent

from database import initialize_database

from database_operations import (
    save_security_report,
    get_security_report
)

from history_routes import history_blueprint

from app_config import API_HOST, API_PORT


# --------------------------------------------------
# Application Initialization
# --------------------------------------------------

logger = get_logger(__name__)

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

app.register_blueprint(history_blueprint)


# --------------------------------------------------
# Error Handlers
# --------------------------------------------------

@app.errorhandler(413)
def request_too_large(error):

    logger.warning("Oversized API request rejected")

    return jsonify({
        "status": "error",
        "message": "Request size exceeds the 1 MB limit"
    }), 413


@app.errorhandler(405)
def method_not_allowed(error):

    return jsonify({
        "status": "error",
        "message": "HTTP method not allowed"
    }), 405


@app.errorhandler(404)
def endpoint_not_found(error):

    return jsonify({
        "status": "error",
        "message": "API endpoint not found"
    }), 404


# --------------------------------------------------
# Home Endpoint
# --------------------------------------------------

@app.route("/", methods=["GET"])
def home():

    return jsonify({
        "application": "SentinelAI",
        "version": "2.0",
        "description": (
            "Generative AI-Powered Cybersecurity "
            "Threat Intelligence System"
        ),
        "status": "running"
    }), 200


# --------------------------------------------------
# Health Check Endpoint
# --------------------------------------------------

@app.route("/health", methods=["GET"])
def health_check():

    return jsonify({
        "service": "SentinelAI API",
        "status": "healthy"
    }), 200


# --------------------------------------------------
# Database Persistence
# --------------------------------------------------

def persist_security_report(report):

    report_id = save_security_report(report)

    saved_report = get_security_report(report_id)

    if saved_report is None:

        raise RuntimeError(
            "Saved security report could not be retrieved"
        )

    logger.info(
        "Security report persisted successfully: ID %s",
        report_id
    )

    return saved_report


# --------------------------------------------------
# Single Security Event Analysis
# --------------------------------------------------

@app.route("/api/analyze", methods=["POST"])
def analyze_security_event():

    logger.info(
        "Security analysis API request received"
    )

    try:

        if not request.is_json:

            return jsonify({
                "status": "error",
                "message": "Request must contain JSON data"
            }), 415

        record = request.get_json(silent=True)

        if not isinstance(record, dict) or not record:

            return jsonify({
                "status": "error",
                "message": "A valid JSON object is required"
            }), 400

        final_state = run_security_agent(record)

        status = final_state.get("status")

        if status == "rejected":

            return jsonify({
                "status": "rejected",
                "message": final_state.get("error")
            }), 400

        if status != "completed":

            logger.error(
                "Security agent workflow failed"
            )

            return jsonify({
                "status": "failed",
                "message": "Security analysis failed"
            }), 500

        report = final_state.get("unified_report")

        if report is None:

            return jsonify({
                "status": "failed",
                "message": "Security report was not generated"
            }), 500

        try:

            saved_report = persist_security_report(report)

        except Exception as error:

            logger.error(
                "Database persistence failed: %s",
                type(error).__name__
            )

            return jsonify({
                "status": "failed",
                "message": (
                    "Security analysis completed, "
                    "but report persistence could not be confirmed"
                )
            }), 500

        logger.info(
            "Security analysis API request completed"
        )

        return jsonify({
            "status": "success",
            "message": "Security event analyzed successfully",
            "report": saved_report
        }), 200

    except HTTPException:

        raise

    except Exception as error:

        logger.error(
            "API request failed: %s",
            type(error).__name__
        )

        return jsonify({
            "status": "error",
            "message": "Internal server error"
        }), 500


# --------------------------------------------------
# Batch Security Event Analysis
# --------------------------------------------------

@app.route("/api/analyze/batch", methods=["POST"])
def analyze_security_batch():

    logger.info(
        "Batch analysis API request received"
    )

    try:

        if not request.is_json:

            return jsonify({
                "status": "error",
                "message": "Request must contain JSON data"
            }), 415

        data = request.get_json(silent=True)

        if not isinstance(data, dict):

            return jsonify({
                "status": "error",
                "message": "A JSON object is required"
            }), 400

        records = data.get("records")

        if not isinstance(records, list) or not records:

            return jsonify({
                "status": "error",
                "message": "A non-empty records list is required"
            }), 400

        if len(records) > 20:

            return jsonify({
                "status": "error",
                "message": "Maximum batch size is 20 records"
            }), 400

        successful_reports = []
        rejected_records = []
        failed_records = []

        for index, record in enumerate(records):

            if not isinstance(record, dict):

                rejected_records.append({
                    "index": index,
                    "reason": "Record must be a JSON object"
                })

                continue

            try:

                final_state = run_security_agent(record)

                status = final_state.get("status")

                report = final_state.get("unified_report")

                if status == "completed" and report is not None:

                    try:

                        saved_report = persist_security_report(
                            report
                        )

                        successful_reports.append(
                            saved_report
                        )

                    except Exception as error:

                        logger.error(
                            "Batch persistence failed for record %d: %s",
                            index,
                            type(error).__name__
                        )

                        failed_records.append({
                            "index": index,
                            "reason": (
                                "Report persistence "
                                "could not be confirmed"
                            )
                        })

                elif status == "rejected":

                    rejected_records.append({
                        "index": index,
                        "reason": final_state.get("error")
                    })

                else:

                    failed_records.append({
                        "index": index,
                        "reason": "Security analysis failed"
                    })

            except Exception as error:

                logger.error(
                    "Batch record %d failed: %s",
                    index,
                    type(error).__name__
                )

                failed_records.append({
                    "index": index,
                    "reason": "Internal processing error"
                })

        summary = {
            "total_records": len(records),
            "successful": len(successful_reports),
            "rejected": len(rejected_records),
            "failed": len(failed_records)
        }

        if len(successful_reports) == len(records):

            batch_status = "success"

        elif successful_reports:

            batch_status = "partial_success"

        else:

            batch_status = "unsuccessful"

        logger.info(
            "Batch analysis completed: %s",
            summary
        )

        return jsonify({
            "status": batch_status,
            "summary": summary,
            "reports": successful_reports,
            "rejected_records": rejected_records,
            "failed_records": failed_records
        }), 200

    except HTTPException:

        raise

    except Exception as error:

        logger.error(
            "Batch API failed: %s",
            type(error).__name__
        )

        return jsonify({
            "status": "error",
            "message": "Internal server error"
        }), 500


# --------------------------------------------------
# Application Startup
# --------------------------------------------------

if __name__ == "__main__":

    initialize_database()

    logger.info(
        "Starting SentinelAI Flask API on %s:%s",
        API_HOST,
        API_PORT
    )

    app.run(
        host=API_HOST,
        port=API_PORT,
        debug=False
    )
