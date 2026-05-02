import functools
import pathlib
import os
import subprocess
import psycopg2
import flask
import dotenv
from . import db
from . import utils
from werkzeug.utils import secure_filename
import bcrypt

dotenv.load_dotenv()

BASE_DIR = pathlib.Path(__file__).resolve().parent.parent

DB_HOST = os.getenv("DB_HOST", "db")
DB_PORT = os.getenv("DB_PORT", "5432")
DB_USER = os.getenv("DB_USER", "postgres")
DB_PASSWORD = os.getenv("DB_PASSWORD", "postgres")
DB_NAME = os.getenv("DB_NAME", "docdb")

UPLOAD_FOLDER = "uploads"

def get_db():
    return psycopg2.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASSWORD,
        dbname=DB_NAME,
    )

def create_app():
    app = flask.Flask(
        __name__,
        template_folder=str(BASE_DIR / "templates"),
        static_folder=str(BASE_DIR / "static"),
    )

    # V-14 — secret
    secret_key = os.getenv("SECRET_KEY")
    if not secret_key:
        raise RuntimeError("SECRET_KEY não está definida")
    app.secret_key = secret_key

    # V-17 — cookies
    app.config["SESSION_COOKIE_SECURE"] = False # no fim trocar para True se possivel 
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

    register_routes(app)

    return app

def get_documents_for_user(cur, owner_id):
    cur.execute(
        """
        SELECT id, title, filename, uploaded_at
        FROM documents
        WHERE owner_id = %s
        ORDER BY uploaded_at DESC
        """,
        (owner_id,)
    )
    return cur.fetchall()

def extract_metadata(filename):
    try:
        result = subprocess.run(
            ["stat", str(filename)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return result.stdout + result.stderr
    except Exception:
        return ""

def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in flask.session:
            flask.flash("Please log in first.", "error")
            return flask.redirect(flask.url_for("login"))
        return fn(*args, **kwargs)

    return wrapper

def admin_required(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in flask.session:
            flask.flash("Please log in first.", "error")
            return flask.redirect(flask.url_for("login"))
        if flask.session.get("role") != "admin":
            flask.abort(403)
        return fn(*args, **kwargs)

    return wrapper

def register_routes(app):

    @app.route("/")
    def index():
        if flask.session.get("user_id"):
            return flask.redirect(flask.url_for("documents_page"))
        return flask.redirect(flask.url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():

        if flask.request.method == "POST":
            username = flask.request.form.get("username", "")
            password = flask.request.form.get("password", "")

            conn = get_db()
            cur = conn.cursor()

            user = db.get_user_by_username(cur, username)

            cur.close()
            conn.close()

            if user and not user[3] and bcrypt.checkpw(password.encode("utf-8"), user[2].encode("utf-8")):
                flask.session.clear()
                flask.session["user_id"] = user[0] 
                flask.session["username"] = user[1]
                flask.session["role"] = user[4]
                return flask.redirect(flask.url_for("documents_page"))

            flask.flash("Invalid credentials.", "error")

        return flask.render_template("login.html")

    @app.route("/logout")
    def logout():
        flask.session.clear()
        return flask.redirect(flask.url_for("login"))

    @app.route("/documents/<int:document_id>")
    @login_required
    def document_details(document_id):
        conn = get_db()
        cur = conn.cursor()

        cur.execute(
            """
            SELECT id, owner_id, title, filename, metadata
            FROM documents
            WHERE id = %s
            """,
            (document_id,)
        )

        row = cur.fetchone()

        cur.close()
        conn.close()

        if not row:
            return "Document not found", 404

        # V-04 — verificar ownership: só o dono pode ver o documento
        current_user_id = flask.session.get("user_id")
        owner_id = row[1]

        if current_user_id != owner_id:
            flask.abort(403)

        document = {
            "id": row[0],
            "owner_id": row[1],
            "title": row[2],
            "filename": row[3],
            "metadata": row[4],
        }

        return flask.render_template("document_details.html", document=document)

    @app.route("/documents")
    @login_required
    def documents_page():
        requested_user_id = flask.request.args.get("user_id")
        current_user_id = flask.session.get("user_id")

        owner_id = requested_user_id or current_user_id

        conn = get_db()
        cur = conn.cursor()

        docs = get_documents_for_user(cur, owner_id)

        cur.close()
        conn.close()

        documents = [
            {
                "id": d[0],
                "title": d[1],
                "filename": d[2],
                "uploaded_at": d[3],
            }
            for d in docs
        ]

        return flask.render_template(
            "documents.html",
            documents=documents,
            requested_user_id=owner_id,
            current_user_id=current_user_id,
            username=flask.session.get("username"),
        )

    @app.route("/documents/upload", methods=["POST"])
    @login_required
    def upload_document():
        user_id = flask.session.get("user_id")
        title = flask.request.form.get("title", "Untitled")
        uploaded_file = flask.request.files.get("document")

        if not uploaded_file or uploaded_file.filename == "":
            flask.flash("Please choose a file.", "error")
            return flask.redirect(flask.url_for("documents_page"))

        # V-03 
        filename = utils.sanitize_filename(uploaded_file.filename)
        if not filename:
            flask.flash("File type not allowed.", "error")
            return flask.redirect(flask.url_for("documents_page"))

        # V-03 
        ext = os.path.splitext(filename)[1].lower()
        if not utils.validate_magic_bytes(uploaded_file.stream, ext):
            flask.flash("File content does not match its extension.", "error")
            return flask.redirect(flask.url_for("documents_page"))

        upload_folder = BASE_DIR / app.config["UPLOAD_FOLDER"]
        upload_folder.mkdir(parents=True, exist_ok=True)

        # V-03 
        destination = upload_folder / filename
        uploaded_file.save(destination)
        metadata = extract_metadata(destination)

        conn = get_db()
        cur = conn.cursor()

        cur.execute(
            """
            INSERT INTO documents (owner_id, title, filename, metadata)
            VALUES (%s, %s, %s, %s)
            """,
            (user_id, title, filename, metadata),
        )
        conn.commit()

        cur.close()
        conn.close()

        return flask.redirect(flask.url_for("documents_page", uploaded=title))

    @app.route("/health")
    def health():
        try:
            conn = get_db()
            cur = conn.cursor()
            cur.execute("SELECT 1")
            cur.close()
            conn.close()
            return {"status": "ok"}, 200
        except Exception:
            return {"status": "error"}, 500


    # ------------------------------------------------------------------
    # Planned / Not Yet Implemented Endpoints
    #
    # The following routes are part of the intended system interface and
    # are not implemented in the baseline version of the application.
    #
    # The expected behavior of these endpoints is summarized below.
    #
    # Document operations
    #
    #   GET  /documents/<id>/download
    #       Download the specified document.
    #       Success: returns file contents (HTTP 200)
    #       Errors: 404 if the document does not exist
    #
    #   POST /documents/<id>/share
    #       Share a document with another user.
    #       Form parameter:
    #           shared_with  -> target user id
    #       Success: redirect or confirmation (HTTP 302 or 200)
    #
    # Shared documents
    #
    #   GET  /shared
    #       Display documents that were shared with the current user.
    #       Success: HTTP 200
    #
    #   GET  /shared/<id>/download
    #       Download a document that was shared with the current user.
    #       Success: returns file contents (HTTP 200)
    #
    # Administration
    #
    #   GET  /admin/users
    #       Display a list of users in the system.
    #       Success: HTTP 200
    #
    #   POST /admin/users/<id>/enable
    #       Enable a user account.
    #       Success: redirect or confirmation (HTTP 302 or 200)
    #
    #   POST /admin/users/<id>/disable
    #       Disable a user account.
    #       Success: redirect or confirmation (HTTP 302 or 200)
    #
    # ------------------------------------------------------------------

    @app.route("/admin/users")
    @admin_required
    def admin_users():
        conn = get_db()
        cur = conn.cursor()

        rows = db.get_all_users(cur)

        cur.close()
        conn.close()

        users = [
            {
                "id": r[0],
                "username": r[1],
                "is_disabled": r[2],
                "role": r[3],
            }
            for r in rows
        ]

        return flask.render_template(
            "users.html",
            users=users,
            current_user_id=flask.session.get("user_id"),
            username=flask.session.get("username"),
        )

    @app.route("/admin/users/<int:user_id>/disable", methods=["POST"])
    @admin_required
    def admin_disable_user(user_id):
        conn = get_db()
        cur = conn.cursor()

        db.set_user_disabled(cur, user_id, True)
        conn.commit()

        cur.close()
        conn.close()

        return flask.redirect(flask.url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/enable", methods=["POST"])
    @admin_required
    def admin_enable_user(user_id):
        conn = get_db()
        cur = conn.cursor()

        db.set_user_disabled(cur, user_id, False)
        conn.commit()

        cur.close()
        conn.close()

        return flask.redirect(flask.url_for("admin_users"))