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
    abort
)

from flask_login import current_user

from app.security.access import role_required

from app.services.staff_service import (
    get_pending_staff,
    get_staff_accounts,
    get_approved_staff,
    get_all_cases,
    review_staff_registration,
    assign_case,
    promote_staff_to_administrator
)

from app.services.audit_service import get_audit_history

from app.services.case_service import delete_case

admin_bp = Blueprint(
    "admin",
    __name__,
    url_prefix="/admin"
)

from app.services.account_service import (
    get_pending_account_deletion_requests,
    review_account_deletion_request
)

# Administrator dashboard
@admin_bp.route("/dashboard", methods=["GET"])
@role_required("administrator")
def dashboard():

    pending_staff_accounts = get_pending_staff()

    audit_history = get_audit_history()

    return render_template(
        "admin/dashboard.html",
        pending_staff=pending_staff_accounts,
        audit_history=audit_history
    )


# Staff approval and rejection
@admin_bp.route(
    "/pending-staff",
    methods=["GET", "POST"]
)
@role_required("administrator")
def pending_staff():

    if request.method == "POST":

        staff_id = request.form.get(
            "staff_id",
            type=int
        )

        decision = request.form.get(
            "decision",
            ""
        )

        if staff_id is None or decision not in (
            "approved",
            "rejected"
        ):
            abort(400)

        review_staff_registration(
            int(current_user.id),
            staff_id,
            decision
        )

        flash(
            "Staff registration reviewed successfully.",
            "success"
        )

        return redirect(
            url_for("admin.pending_staff")
        )

    return render_template(
        "admin/pending_staff.html",
        pending_staff=get_pending_staff()
    )


# Case assignment
@admin_bp.route(
    "/assign-cases",
    methods=["GET", "POST"]
)
@role_required("administrator")
def assign_cases():

    if request.method == "POST":

        case_id = request.form.get(
            "case_id",
            type=int
        )

        staff_id = request.form.get(
            "staff_id",
            type=int
        )

        if case_id is None or staff_id is None:
            abort(400)

        assign_case(
            int(current_user.id),
            case_id,
            staff_id
        )

        flash(
            "Case assignment updated successfully.",
            "success"
        )

        return redirect(
            url_for("admin.assign_cases")
        )

    return render_template(
        "admin/assign_cases.html",
        cases=get_all_cases(),
        approved_staff=get_approved_staff()
    )


# Staff account management
@admin_bp.route(
    "/manage-staff",
    methods=["GET", "POST"]
)
@role_required("administrator")
def manage_staff():

    if request.method == "POST":

        if not current_user.is_initial_admin:
            abort(403)

        staff_id = request.form.get(
            "staff_id",
            type=int
        )

        if staff_id is None:
            abort(400)

        promote_staff_to_administrator(
            int(current_user.id),
            staff_id
        )

        flash(
            "Staff member promoted successfully.",
            "success"
        )

        return redirect(
            url_for("admin.manage_staff")
        )

    return render_template(
        "admin/manage_staff.html",
        staff_accounts=get_staff_accounts(),
        is_initial_admin=current_user.is_initial_admin
    )


@admin_bp.route(
    "/cases/<int:case_id>/delete",
    methods=["POST"]
)
@role_required("administrator")
def delete_admin_case(case_id):
    if request.form.get("confirm_delete") != "yes":
        abort(400)

    deleted = delete_case(
        int(current_user.id),
        case_id
    )

    if not deleted:
        abort(404)

    flash("Support case deleted.", "success")
    return redirect(url_for("admin.assign_cases"))


@admin_bp.route(
    "/account-deletion-requests",
    methods=["GET", "POST"]
)
@role_required("administrator")
def account_deletion_requests():
    if request.method == "POST":
        request_id = request.form.get("request_id", type=int)
        decision = request.form.get("decision", "")

        if request_id is None or decision not in ("approved", "rejected"):
            abort(400)

        reviewed = review_account_deletion_request(
            int(current_user.id),
            request_id,
            decision
        )

        if not reviewed:
            abort(404)

        flash("Account deletion request reviewed.", "success")
        return redirect(url_for("admin.account_deletion_requests"))

    return render_template(
        "admin/account_deletion_requests.html",
        requests=get_pending_account_deletion_requests()
    )