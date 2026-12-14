"""
TESTIMONY DUMBILI - 2608552
Trinity University
COM-7033 Student Support Case Management System
Main application routes.
"""

from flask import (
    Blueprint,
    render_template
)


# Main application blueprint
main_bp = Blueprint(
    "main",
    __name__
)


# Homepage
@main_bp.route("/", methods=["GET"])
def index():

    return render_template(
        "index.html"
    )