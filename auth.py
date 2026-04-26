import secrets
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from werkzeug.security import check_password_hash

from extensions import limiter
from models import (
    LOCKOUT_MINUTES,
    clear_login_failures,
    create_user,
    get_user_by_username,
    is_locked_out,
    record_login_failure,
    validate_password,
    validate_username,
)

auth_bp = Blueprint("auth", __name__)


def generate_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def validate_csrf(submitted_token):
    stored_token = session.get("csrf_token")
    return stored_token and submitted_token and secrets.compare_digest(stored_token, submitted_token)


@auth_bp.app_context_processor
def inject_csrf_token():
    return {"csrf_token": generate_csrf_token}


def _login_subject(username):
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
    return f"{username.lower()}|{client_ip.split(',')[0].strip()}"


def _client_ip():
    forwarded_for = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
    return forwarded_for.split(",")[0].strip()


def _is_safe_redirect_target(target):
    if not target:
        return False
    host_url = urlparse(request.host_url)
    redirect_url = urlparse(urljoin(request.host_url, target))
    return redirect_url.scheme in {"http", "https"} and host_url.netloc == redirect_url.netloc


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        if not validate_csrf(request.form.get("csrf_token", "")):
            flash("Invalid request token. Please try again.", "error")
            return redirect(url_for("auth.register"))

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        username_error = validate_username(username)
        password_error = validate_password(password)
        existing_user = get_user_by_username(current_app, username)

        if username_error:
            flash(username_error, "error")
        elif password_error:
            flash(password_error, "error")
        elif existing_user:
            flash("That username is already registered.", "error")
            current_app.logger.warning(
                "event=registration_rejected user_id=anonymous username=%s ip=%s reason=duplicate_username",
                username,
                _client_ip(),
            )
        else:
            user = create_user(current_app, username, password)
            current_app.logger.info(
                "event=registration_success user_id=%s username=%s ip=%s",
                user.id,
                user.username,
                _client_ip(),
            )
            flash("Registration successful. Please sign in.", "success")
            return redirect(url_for("auth.login"))

    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        if not validate_csrf(request.form.get("csrf_token", "")):
            flash("Invalid request token. Please try again.", "error")
            return redirect(url_for("auth.login"))

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        username_error = validate_username(username)
        password_error = "Password is required." if not password else None
        if username_error or password_error:
            current_app.logger.warning(
                "event=login_failure user_id=anonymous username=%s ip=%s reason=input_validation",
                username or "missing",
                _client_ip(),
            )
            flash(username_error or password_error, "error")
            return render_template("login.html")

        subject = _login_subject(username)
        locked, locked_until = is_locked_out(current_app, subject)
        if locked:
            current_app.logger.warning(
                "event=login_blocked user_id=anonymous username=%s ip=%s reason=lockout",
                username,
                _client_ip(),
            )
            remaining_minutes = max(
                1,
                int((locked_until - datetime.now(timezone.utc)).total_seconds() // 60),
            )
            flash(
                f"Too many failed login attempts. Try again in about {remaining_minutes} minute(s).",
                "error",
            )
            return render_template("login.html")

        user = get_user_by_username(current_app, username)
        if not user or not check_password_hash(user.password, password):
            record_login_failure(current_app, subject)
            current_app.logger.warning(
                "event=login_failure user_id=anonymous username=%s ip=%s reason=invalid_credentials",
                username,
                _client_ip(),
            )
            flash("Invalid username or password.", "error")
            return render_template("login.html")

        clear_login_failures(current_app, subject)
        session.clear()
        session["csrf_token"] = secrets.token_urlsafe(32)
        session.permanent = True
        login_user(user, remember=False, fresh=True)
        current_app.logger.info(
            "event=login_success user_id=%s username=%s ip=%s",
            user.id,
            user.username,
            _client_ip(),
        )
        flash("You are now signed in.", "success")
        next_page = request.args.get("next")
        if next_page and _is_safe_redirect_target(next_page):
            return redirect(next_page)
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    if not validate_csrf(request.form.get("csrf_token", "")):
        flash("Invalid request token. Please try again.", "error")
        return redirect(url_for("dashboard"))

    current_app.logger.info(
        "event=logout user_id=%s username=%s ip=%s",
        current_user.id,
        current_user.username,
        _client_ip(),
    )
    logout_user()
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("auth.login"))
