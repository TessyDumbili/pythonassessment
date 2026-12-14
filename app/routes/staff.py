"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System
Staff case management routes.
"""

from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    abort
)

from flask_login import current_user

from app.security.access import role_required

from app.services.case_service import (
    CASE_STATUSES,
    get_assigned_cases,
    get_assigned_case,
    get_internal_notes,
    update_case_status,
    add_internal_note
)


staff_bp = Blueprint(
    "staff",
    __name__,
    url_prefix="/staff"
)


# Staff dashboard
@staff_bp.route("/dashboard", methods=["GET"])
@role_required("staff")
def dashboard():

    assigned_cases = get_assigned_cases(
        int(current_user.id)
    )

    return render_template(
        "staff/dashboard.html",
        cases=assigned_cases
    )


# Assigned cases
@staff_bp.route("/cases", methods=["GET"])
@role_required("staff")
def assigned_cases():

    cases = get_assigned_cases(
        int(current_user.id)
    )

    return render_template(
        "staff/assigned_cases.html",
        cases=cases
    )


# Assigned case details
@staff_bp.route(
    "/cases/<int:case_id>",
    methods=["GET", "POST"]
)
@role_required("staff")
def case_detail(case_id):

    staff_id = int(current_user.id)

    case = get_assigned_case(
        staff_id,
        case_id
    )

    if case is None:
        abort(404)

    errors = {}

    if request.method == "POST":

        action = request.form.get(
            "action",
            ""
        )

        if action == "update_status":

            new_status = request.form.get(
                "status",
                ""
            )

            success = update_case_status(
                staff_id,
                case_id,
                new_status
            )

            if success:

                flash(
                    "Case status updated successfully.",
                    "success"
                )

                return redirect(
                    url_for(
                        "staff.case_detail",
                        case_id=case_id
                    )
                )

            errors["status"] = "Invalid case status."

        elif action == "add_note":

            note_text = request.form.get(
                "note_text",
                ""
            )

            success = add_internal_note(
                staff_id,
                case_id,
                note_text
            )

            if success:

                flash(
                    "Internal note added successfully.",
                    "success"
                )

                return redirect(
                    url_for(
                        "staff.case_detail",
                        case_id=case_id
                    )
                )

            errors["note"] = (
                "Note must contain between "
                "1 and 5000 characters."
            )

        else:

            errors["general"] = "Invalid action."

    notes = get_internal_notes(
        staff_id,
        case_id
    )

    return render_template(
        "staff/case_detail.html",
        case=case,
        notes=notes,
        statuses=CASE_STATUSES,
        errors=errors
    )