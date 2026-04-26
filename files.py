from pathlib import Path
from uuid import uuid4

from flask import Blueprint, current_app, flash, redirect, render_template, request, send_from_directory, url_for
from flask_login import current_user, login_required
from werkzeug.datastructures import FileStorage
from werkzeug.exceptions import Forbidden, NotFound
from werkzeug.utils import secure_filename

from auth import validate_csrf
from extensions import limiter
from models import create_file_record, get_file_by_id, get_files_for_user

files_bp = Blueprint("files", __name__)

ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg", "txt"}
BLOCKED_EXTENSIONS = {
    "exe",
    "php",
    "js",
    "sh",
    "bat",
    "cmd",
    "msi",
    "dll",
    "com",
    "jar",
}


def get_upload_folder(app):
    upload_folder = Path(app.instance_path) / "uploads"
    upload_folder.mkdir(parents=True, exist_ok=True)
    return upload_folder


def _split_filename(filename):
    safe_name = secure_filename(filename or "")
    if not safe_name or "." not in safe_name:
        return "", ""
    stem, extension = safe_name.rsplit(".", 1)
    return stem, extension.lower()


def _looks_like_pdf(header):
    return header.startswith(b"%PDF-")


def _looks_like_png(header):
    return header.startswith(b"\x89PNG\r\n\x1a\n")


def _looks_like_jpeg(header):
    return header.startswith(b"\xff\xd8\xff")


def _looks_like_text(sample):
    if not sample:
        return True
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return b"\x00" not in sample


def _validate_file_signature(file_storage, extension):
    sample = file_storage.stream.read(2048)
    file_storage.stream.seek(0)

    if extension == "pdf":
        return _looks_like_pdf(sample)
    if extension == "png":
        return _looks_like_png(sample)
    if extension in {"jpg", "jpeg"}:
        return _looks_like_jpeg(sample)
    if extension == "txt":
        return _looks_like_text(sample)
    return False


def _validate_upload(file_storage):
    if not isinstance(file_storage, FileStorage) or not file_storage.filename:
        return None, None, "Please choose a file to upload."

    original_name = secure_filename(file_storage.filename)
    stem, extension = _split_filename(original_name)

    if not original_name or not stem or not extension:
        return None, None, "Uploaded files must include a valid filename and extension."
    if len(original_name) > 120:
        return None, None, "Filename is too long."
    if extension in BLOCKED_EXTENSIONS:
        return None, None, "That file type is not permitted."
    if extension not in ALLOWED_EXTENSIONS:
        return None, None, "Only PDF, PNG, JPG, JPEG, and TXT files are allowed."
    if not _validate_file_signature(file_storage, extension):
        return None, None, "The uploaded file content does not match the allowed file type."

    return original_name, extension, None


@files_bp.route("/files/upload", methods=["GET", "POST"])
@files_bp.route("/upload", methods=["GET", "POST"])
@login_required
@limiter.limit("10 per minute", methods=["POST"])
def upload():
    if request.method == "POST":
        if not validate_csrf(request.form.get("csrf_token", "")):
            flash("Invalid request token. Please try again.", "error")
            return redirect(url_for("files.upload"))

        uploaded_file = request.files.get("file")
        safe_original_name, extension, error = _validate_upload(uploaded_file)
        if error:
            current_app.logger.warning(
                "event=file_upload_rejected user_id=%s ip=%s filename=%s reason=%s",
                current_user.id,
                request.remote_addr or "unknown",
                secure_filename(uploaded_file.filename) if uploaded_file and uploaded_file.filename else "missing",
                error,
            )
            flash(error, "error")
            return render_template("upload.html", allowed_extensions=sorted(ALLOWED_EXTENSIONS))

        # Randomized storage names prevent predictable file paths and metadata leakage.
        storage_name = f"{uuid4().hex}.{extension}"
        destination = get_upload_folder(current_app) / storage_name
        uploaded_file.save(destination)
        stored_file = create_file_record(current_app, storage_name, safe_original_name, current_user.id)
        current_app.logger.info(
            "event=file_upload_success user_id=%s ip=%s file_id=%s filename=%s",
            current_user.id,
            request.remote_addr or "unknown",
            stored_file.id,
            stored_file.original_filename,
        )

        flash("File uploaded securely.", "success")
        return redirect(url_for("files.list_files"))

    return render_template("upload.html", allowed_extensions=sorted(ALLOWED_EXTENSIONS))


@files_bp.route("/files", methods=["GET"])
@login_required
def list_files():
    stored_files = get_files_for_user(current_app, current_user.id)
    return render_template("files.html", files=stored_files)


@files_bp.route("/download/<int:file_id>", methods=["GET"])
@login_required
def download(file_id):
    stored_file = get_file_by_id(current_app, file_id)
    if not stored_file:
        current_app.logger.warning(
            "event=file_download_missing user_id=%s ip=%s file_id=%s",
            current_user.id,
            request.remote_addr or "unknown",
            file_id,
        )
        raise NotFound()
    if stored_file.owner_id != current_user.id:
        current_app.logger.warning(
            "event=file_download_denied user_id=%s ip=%s file_id=%s owner_id=%s",
            current_user.id,
            request.remote_addr or "unknown",
            file_id,
            stored_file.owner_id,
        )
        raise Forbidden()

    upload_folder = get_upload_folder(current_app)
    if not (upload_folder / stored_file.filename).is_file():
        current_app.logger.warning(
            "event=file_download_missing_blob user_id=%s ip=%s file_id=%s",
            current_user.id,
            request.remote_addr or "unknown",
            file_id,
        )
        raise NotFound()

    current_app.logger.info(
        "event=file_download_success user_id=%s ip=%s file_id=%s filename=%s",
        current_user.id,
        request.remote_addr or "unknown",
        stored_file.id,
        stored_file.original_filename,
    )
    return send_from_directory(
        upload_folder,
        stored_file.filename,
        as_attachment=True,
        download_name=stored_file.original_filename,
        max_age=0,
    )
