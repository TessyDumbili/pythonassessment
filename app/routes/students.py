"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System
Student case management routes.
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
    CASE_CATEGORIES,
    create_student_case,
    get_student_cases,
    get_student_case,
    get_student_case_summary
)


students_bp = Blueprint(
    "students",
    __name__,
    url_prefix="/student"
)


# Student dashboard
@students_bp.route("/dashboard", methods=["GET"])
@role_required("student")
def dashboard():

    student_id = int(current_user.id)

    summary = get_student_case_summary(student_id)

    recent_cases = get_student_cases(student_id)[:5]

    return render_template(
        "student/dashboard.html",
        summary=summary,
        recent_cases=recent_cases
    )


# Submit support case
@students_bp.route("/cases/new", methods=["GET", "POST"])
@role_required("student")
def submit_case():

    errors = {}
    form_data = {}

    if request.method == "POST":

        form_data = {
            "category": request.form.get("category", ""),
            "subject": request.form.get("subject", ""),
            "description": request.form.get("description", "")
        }

        case_id, errors = create_student_case(
            int(current_user.id),
            form_data["category"],
            form_data["subject"],
            form_data["description"]
        )

        if case_id is not None:

            flash(
                "Your support case has been submitted.",
                "success"
            )

            return redirect(
                url_for(
                    "students.case_detail",
                    case_id=case_id
                )
            )

    return render_template(
        "student/submit_case.html",
        categories=CASE_CATEGORIES,
        errors=errors,
        form_data=form_data
    )


# View student cases
@students_bp.route("/cases", methods=["GET"])
@role_required("student")
def cases():

    student_cases = get_student_cases(
        int(current_user.id)
    )

    return render_template(
        "student/cases.html",
        cases=student_cases
    )


# View individual case
@students_bp.route("/cases/<int:case_id>", methods=["GET"])
@role_required("student")
def case_detail(case_id):

    student_case = get_student_case(
        int(current_user.id),
        case_id
    )

    if student_case is None:
        abort(404)

    return render_template(
        "student/case_detail.html",
        case=student_case
    )
