"""
CSRF protection configuration.
"""

from flask_wtf.csrf import CSRFError


def init_csrf(app, csrf):

    csrf.init_app(app)

    @app.errorhandler(CSRFError)
    def handle_csrf_error(_error):

        return (
            "Your request could not be verified. "
            "Please refresh the page and try again.",
            400
        )