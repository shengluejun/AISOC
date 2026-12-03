
from memory.s2_investigation import (
    run_s2_investigation
)

from investigation.context_builder import (
    build_investigation_context
)

from investigation.ai_investigation_specialist import (
    run_ai_investigation
)


from investigation.evidence_validator import (
    validate_ai_analysis
)

from storage.ai_analysis_store import (
    save_ai_analysis
)

from storage.audit_store import (
    write_audit_event
)

from investigation.data_protection import (
    protect_investigation_context
)


def build_s3_result(
    result,
    status,
    analysis_record=None,
    error=None,
    error_count=0,
    audit_written=False
):

    return {
        **result,

        "s3_success": status == "COMPLETED",

        "s3_status": status,

        "s3_error": error,

        "validation_error_count": error_count,

        "ai_analysis_record": analysis_record,

        "s3_audit_written": audit_written,

        "human_review_required": True,

        "response_execution_allowed": False
    }


def finish_s3(
    result,
    status,
    analysis_record=None,
    error=None,
    error_count=0
):

    case_id = result.get("case_id")

    analysis_id = (
        analysis_record.get("analysis_id")
        if analysis_record is not None
        else None
    )

    try:

        write_audit_event(
            event_type=f"S3_INVESTIGATION_{status}",

            case_id=case_id,

            details={
                "alert_id": result.get("alert_id"),

                "status": status,

                "analysis_id": analysis_id,

                "error": error,

                "validation_error_count": error_count,

                "human_review_required": True,

                "data_protection": result.get(
                    "data_protection"),

                "response_execution_allowed": False
            }
        )

    except Exception:

        failed_result = build_s3_result(
            result=result,
            status="AUDIT_FAILED",
            error="AUDIT_WRITE_FAILED",
            error_count=error_count
        )

        failed_result["original_s3_status"] = status

        failed_result["pending_analysis_id"] = (
            analysis_id
        )

        failed_result["recovery_required"] = True

        return failed_result

    return build_s3_result(
        result=result,
        status=status,
        analysis_record=analysis_record,
        error=error,
        error_count=error_count,
        audit_written=True
    )


def run_s3_investigation(
    alert_id,
    ai_client=None,
    use_ai=False,
    allow_ai_data_transfer=False,
    min_score=20,
    limit=10
):

    if type(use_ai) is not bool:
        raise TypeError("use_ai must be a boolean.")

    if type(allow_ai_data_transfer) is not bool:
        raise TypeError(
            "allow_ai_data_transfer must be a boolean."
        )

    if use_ai and not callable(ai_client):
        raise TypeError(
            "A callable AI client is required."
        )

    result = run_s2_investigation(
        alert_id=alert_id,
        use_ai=False,
        min_score=min_score,
        limit=limit
    )

    if result.get("success") is not True:

        return build_s3_result(
            result=result,
            status="SKIPPED",
            error="BASE_INVESTIGATION_FAILED"
        )

    if not use_ai:

        return finish_s3(
            result=result,
            status="SKIPPED",
            error="AI_DISABLED"
        )

    if not allow_ai_data_transfer:

        return finish_s3(
            result=result,
            status="SKIPPED",
            error="AI_DATA_TRANSFER_NOT_ALLOWED"
        )

    try:

        context = build_investigation_context(
            result
        )

    except Exception:

        return finish_s3(
            result=result,
            status="FAILED",
            error="CONTEXT_BUILD_FAILED"
        )

    if not context["evidence"]["events"]:

        return finish_s3(
            result=result,
            status="SKIPPED",
            error="NO_AVAILABLE_EVIDENCE"
        )

    
    try:

        protection_result = (
            protect_investigation_context(
                context
            )
        )

        protected_context = (
            protection_result["context"]
        )

    except Exception:

        return finish_s3(
            result=result,
            status="FAILED",
            error="DATA_PROTECTION_FAILED"
        )

    result = {
        **result,
        "data_protection": {
            "protection_version": (
                protection_result[
                    "protection_version"
                ]
            ),
            "redacted_fields": (
                protection_result[
                    "redacted_fields"
                ]
            ),
            "redacted_matches": (
                protection_result[
                    "redacted_matches"
                ]
            )
        }
    }


    try:

        ai_result = run_ai_investigation(
            context=protected_context,
            ai_client=ai_client
        )

    except Exception:

        return finish_s3(
            result=result,
            status="FAILED",
            error="AI_INVESTIGATION_ERROR"
        )

    if ai_result.get("success") is not True:

        return finish_s3(
            result=result,
            status="FAILED",
            error="AI_INVESTIGATION_FAILED"
        )

    try:

        validation_result = validate_ai_analysis(
            context=protected_context,
            ai_result=ai_result
        )

    except Exception:

        return finish_s3(
            result=result,
            status="FAILED",
            error="VALIDATOR_ERROR"
        )

    if validation_result.get("validated") is not True:

        return finish_s3(
            result=result,
            status="REJECTED",
            error="EVIDENCE_VALIDATION_FAILED",
            error_count=validation_result.get(
                "error_count", 0
            )
        )

    try:

        analysis_record = save_ai_analysis(
            case_id=result["case_id"],
            validation_result=validation_result
        )

    except Exception:

        return finish_s3(
            result=result,
            status="FAILED",
            error="ANALYSIS_STORAGE_FAILED"
        )

    return finish_s3(
        result=result,
        status="COMPLETED",
        analysis_record=analysis_record
    )
