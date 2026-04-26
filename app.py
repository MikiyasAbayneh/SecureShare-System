import logging
import os
import secrets
from datetime import timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask, render_template, request
from flask_login import LoginManager, current_user, login_required
from werkzeug.exceptions import RequestEntityTooLarge

from auth import auth_bp
from extensions import limiter
from files import files_bp
from models import get_user_by_id, init_db


def configure_logging(app):
    log_directory = Path(app.instance_path)
    log_directory.mkdir(parents=True, exist_ok=True)
    log_path = log_directory / "security.log"

    handler = RotatingFileHandler(log_path, maxBytes=1_048_576, backupCount=3)
    handler.setLevel(logging.INFO)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))

    app.logger.handlers.clear()
    app.logger.setLevel(logging.INFO)
    app.logger.propagate = False
    app.logger.addHandler(handler)


def create_app():
    app = Flask(
        __name__,
        instance_relative_config=True,
        template_folder="templates",
        static_folder="static",
        static_url_path="/static",
    )
    secret_key = os.environ.get("SECRET_KEY")
    use_secure_cookies = os.environ.get("SESSION_COOKIE_SECURE", "1").lower() not in {"0", "false", "no"}
    use_secure_remember_cookie = os.environ.get("REMEMBER_COOKIE_SECURE", "1").lower() not in {"0", "false", "no"}

    app.config.update(
        # Avoid hardcoded secrets; production should provide SECRET_KEY via environment.
        SECRET_KEY=secret_key or secrets.token_hex(32),
        DEBUG=False,
        TESTING=False,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=use_secure_cookies,
        SESSION_COOKIE_SAMESITE="Strict",
        REMEMBER_COOKIE_HTTPONLY=True,
        REMEMBER_COOKIE_SECURE=use_secure_remember_cookie,
        REMEMBER_COOKIE_SAMESITE="Strict",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        SESSION_REFRESH_EACH_REQUEST=True,
        MAX_CONTENT_LENGTH=5 * 1024 * 1024,
        RATELIMIT_HEADERS_ENABLED=False,
    )

    init_db(app)
    configure_logging(app)
    limiter.init_app(app)

    if not secret_key:
        app.logger.warning("event=missing_secret_key user_id=system detail=ephemeral_secret_key_generated")

    login_manager = LoginManager()
    login_manager.login_view = "login"
    login_manager.login_message_category = "error"
    login_manager.session_protection = "strong"
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        if not user_id.isdigit():
            return None
        return get_user_by_id(app, int(user_id))

    app.register_blueprint(auth_bp)
    app.register_blueprint(files_bp)
    app.add_url_rule("/login", endpoint="login", view_func=app.view_functions["auth.login"], methods=["GET", "POST"])
    app.add_url_rule("/register", endpoint="register", view_func=app.view_functions["auth.register"], methods=["GET", "POST"])
    app.add_url_rule("/logout", endpoint="logout", view_func=app.view_functions["auth.logout"], methods=["POST"])
    app.add_url_rule("/upload", endpoint="upload", view_func=app.view_functions["files.upload"], methods=["GET", "POST"])
    app.add_url_rule("/files", endpoint="list_files", view_func=app.view_functions["files.list_files"], methods=["GET"])

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/dashboard")
    @login_required
    def dashboard():
        return render_template("dashboard.html", username=current_user.username)

    @app.errorhandler(RequestEntityTooLarge)
    def handle_large_upload(_error):
        return render_template("error.html", message="File exceeds the 5 MB upload limit."), 413

    @app.errorhandler(429)
    def handle_rate_limit(_error):
        app.logger.warning(
            "event=rate_limit_triggered user_id=unknown ip=%s path=%s",
            request.remote_addr or "unknown",
            request.path,
        )
        return render_template("error.html", message="Too many requests. Please try again later."), 429

    @app.errorhandler(403)
    def handle_forbidden(_error):
        return render_template("error.html", message="You are not authorized to access that file."), 403

    @app.errorhandler(404)
    def handle_not_found(_error):
        return render_template("error.html", message="The requested resource could not be found."), 404

    @app.errorhandler(500)
    def handle_server_error(error):
        app.logger.error("event=server_error user_id=unknown detail=%s", type(error).__name__)
        return render_template("error.html", message="An unexpected error occurred."), 500

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline';"
        return response

    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=False)
