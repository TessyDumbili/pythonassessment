"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System
Administrator management routes.
"""

from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    abort,
)

from flask_login import current_user

from app.db import query_db
from app.security.access import role_required

from app.services.staff_service import (
    get_pending_staff,
    get_staff_accounts,
    get_approved_staff,
    review_staff_registration,
    promote_staff_to_administrator,
)

from app.services.audit_service import get_audit_history

from app.services.case_service import (
    delete_case,
    get_admin_cases,
    get_admin_case_detail,
    replace_case_staff_assignments,
)

from app.services.account_service import (
    get_pending_account_deletion_requests,
    review_account_deletion_request,
)


admin_bp = Blueprint(
    "admin",
    __name__,
    url_prefix="/admin",
)


# Administrator dashboard
@admin_bp.get("/dashboard")
@role_required("administrator")
def dashboard():

    return render_template(
        "admin/dashboard.html",
        pending_staff=get_pending_staff(),
        audit_history=get_audit_history(),
        cases=get_admin_cases(),
    )


# Review staff registrations
@admin_bp.route(
    "/pending-staff",
    methods=["GET", "POST"],
)
@role_required("administrator")
def pending_staff():

    if request.method == "POST":

        staff_id = request.form.get("staff_id", type=int)
        decision = request.form.get("decision", "")

        if staff_id is None or decision not in (
            "approved",
            "rejected",
        ):
            abort(400)

        reviewed = review_staff_registration(
            int(current_user.id),
            staff_id,
            decision,
        )

        if reviewed is False:
            flash("The staff registration could not be reviewed.", "error")
        else:
            flash("Staff registration reviewed.", "success")

        return redirect(url_for("admin.pending_staff"))

    return render_template(
        "admin/pending_staff.html",
        pending_staff=get_pending_staff(),
    )


# View a case and its internal notes
@admin_bp.get("/cases/<int:case_id>")
@role_required("administrator")
def case_detail(case_id):

    case = get_admin_case_detail(case_id)

    if case is None:
        abort(404)

    assigned_rows = query_db(
        """
        SELECT staff_id
        FROM case_assignments
        WHERE case_id = ?
          AND ended_at IS NULL
        """,
        (case_id,),
    )

    return render_template(
        "admin/case_detail.html",
        case=case,
        staff=get_approved_staff(),
        assigned_ids={row["staff_id"] for row in assigned_rows},
    )


# View cases and assign multiple staff members
@admin_bp.route(
    "/assign-cases",
    methods=["GET", "POST"],
)
@role_required("administrator")
def assign_cases():

    if request.method == "POST":

        case_id = request.form.get("case_id", type=int)
        staff_ids = request.form.getlist("staff_ids")

        if case_id is None:
            abort(400)

        success, error = replace_case_staff_assignments(
            int(current_user.id),
            case_id,
            staff_ids,
        )

        if success:
            flash("Case staff assignments updated.", "success")
        else:
            flash(error, "error")

        return redirect(url_for("admin.assign_cases"))

    return render_template(
        "admin/assign_cases.html",
        cases=get_admin_cases(),
        approved_staff=get_approved_staff(),
    )


# Save staff selected on the case detail page
@admin_bp.post("/cases/<int:case_id>/assign")
@role_required("administrator")
def assign_case_staff(case_id):

    staff_ids = request.form.getlist("staff_ids")

    success, error = replace_case_staff_assignments(
        int(current_user.id),
        case_id,
        staff_ids,
    )

    if success:
        flash("Case staff assignments updated.", "success")
    else:
        flash(error, "error")

    return redirect(
        url_for("admin.case_detail", case_id=case_id)
    )


# Manage staff accounts
@admin_bp.route(
    "/manage-staff",
    methods=["GET", "POST"],
)
@role_required("administrator")
def manage_staff():

    if request.method == "POST":

        if not current_user.is_initial_admin:
            abort(403)

        staff_id = request.form.get("staff_id", type=int)

        if staff_id is None:
            abort(400)

        promoted = promote_staff_to_administrator(
            int(current_user.id),
            staff_id,
        )

        if promoted is False:
            flash("The staff account could not be promoted.", "error")
        else:
            flash("Staff member promoted successfully.", "success")

        return redirect(url_for("admin.manage_staff"))

    return render_template(
        "admin/manage_staff.html",
        staff_accounts=get_staff_accounts(),
        is_initial_admin=current_user.is_initial_admin,
    )


# Delete a support case
@admin_bp.post("/cases/<int:case_id>/delete")
@role_required("administrator")
def delete_admin_case(case_id):

    if request.form.get("confirm_delete") != "yes":
        abort(400)

    deleted = delete_case(
        int(current_user.id),
        case_id,
    )

    if not deleted:
        abort(404)

    flash("Support case deleted.", "success")
    return redirect(url_for("admin.assign_cases"))


# Review account deletion requests
@admin_bp.route(
    "/account-deletion-requests",
    methods=["GET", "POST"],
)
@role_required("administrator")
def account_deletion_requests():

    if request.method == "POST":

        request_id = request.form.get("request_id", type=int)
        decision = request.form.get("decision", "")

        if request_id is None or decision not in (
            "approved",
            "rejected",
        ):
            abort(400)

        reviewed = review_account_deletion_request(
            int(current_user.id),
            request_id,
            decision,
        )

        if not reviewed:
            abort(404)

        flash("Account deletion request reviewed.", "success")

        return redirect(
            url_for("admin.account_deletion_requests")
        )

    return render_template(
        "admin/account_deletion_requests.html",
        requests=get_pending_account_deletion_requests(),
    )