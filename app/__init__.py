import os
import secrets
from urllib.parse import urlparse

import requests
from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    create_engine,
    insert,
    select,
)
from werkzeug.security import check_password_hash, generate_password_hash

metadata = MetaData()

users = Table(
    "users",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("username", String(80), unique=True, nullable=False),
    Column("password", String(255), nullable=False),
)

notes = Table(
    "notes",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("user_id", Integer, nullable=False),
    Column("title", String(200), nullable=False),
    Column("content", Text, nullable=False),
)

# Correctif VULN-08 : en-tetes de securite ajoutes a chaque reponse
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def create_app(database_url=None, secret_key=None):
    app = Flask(__name__)

    # Correctif VULN-07 : aucune cle par defaut, la cle doit etre fournie
    app.secret_key = secret_key or os.environ.get("SECRET_KEY")
    if not app.secret_key:
        raise RuntimeError("La variable d'environnement SECRET_KEY est obligatoire.")

    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
    )

    # Correctif VULN-05 : seuls ces domaines peuvent etre appeles par /api/preview
    allowed_hosts = {
        h.strip().lower()
        for h in os.environ.get("PREVIEW_ALLOWED_HOSTS", "").split(",")
        if h.strip()
    }

    url = database_url or os.environ.get("DATABASE_URL", "sqlite:///dev.db")
    engine = create_engine(url)
    metadata.create_all(engine)
    app.extensions["engine"] = engine

    def current_user_id():
        return session.get("user_id")

    def csrf_token():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return session["csrf_token"]

    @app.context_processor
    def inject_csrf():
        return {"csrf_token": csrf_token}

    @app.before_request
    def verify_csrf():
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            expected = session.get("csrf_token", "")
            if not expected or not secrets.compare_digest(sent, expected):
                abort(400, description="Jeton CSRF invalide.")

    @app.after_request
    def add_security_headers(response):
        response.headers.update(SECURITY_HEADERS)
        return response

    @app.route("/health")
    def health():
        return jsonify(status="ok")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        error = None
        if request.method == "POST":
            username = request.form["username"]
            password = request.form["password"]
            with engine.begin() as conn:
                exists = conn.execute(
                    select(users.c.id).where(users.c.username == username)
                ).first()
                if exists:
                    error = "Ce nom d'utilisateur existe deja."
                else:
                    # Correctif VULN-03 : hachage lent et sale (scrypt)
                    conn.execute(
                        insert(users).values(
                            username=username,
                            password=generate_password_hash(password),
                        )
                    )
                    return redirect(url_for("login"))
        return render_template("login.html", mode="register", error=error)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            username = request.form["username"]
            password = request.form["password"]
            with engine.connect() as conn:
                user = conn.execute(
                    select(users.c.id, users.c.password).where(
                        users.c.username == username
                    )
                ).first()
            if user and check_password_hash(user.password, password):
                session.clear()
                session["user_id"] = user.id
                session["username"] = username
                return redirect(url_for("index"))
            error = "Identifiants invalides."
        return render_template("login.html", mode="login", error=error)

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    def index():
        uid = current_user_id()
        if uid is None:
            return redirect(url_for("login"))
        with engine.connect() as conn:
            rows = conn.execute(
                select(notes).where(notes.c.user_id == uid).order_by(notes.c.id.desc())
            ).all()
        return render_template("index.html", notes=rows, query="")

    @app.route("/notes", methods=["POST"])
    def create_note():
        uid = current_user_id()
        if uid is None:
            return redirect(url_for("login"))
        with engine.begin() as conn:
            conn.execute(
                insert(notes).values(
                    user_id=uid,
                    title=request.form["title"],
                    content=request.form["content"],
                )
            )
        return redirect(url_for("index"))

    @app.route("/search")
    def search():
        uid = current_user_id()
        if uid is None:
            return redirect(url_for("login"))
        q = request.args.get("q", "")
        # Correctif VULN-01 : requete parametree, la saisie n'est jamais concatenee
        query = select(notes).where(
            notes.c.user_id == uid, notes.c.title.contains(q, autoescape=True)
        )
        with engine.connect() as conn:
            rows = conn.execute(query).all()
        return render_template("index.html", notes=rows, query=q)

    @app.route("/api/notes")
    def api_notes():
        uid = current_user_id()
        if uid is None:
            return jsonify(error="authentification requise"), 401
        with engine.connect() as conn:
            rows = conn.execute(select(notes).where(notes.c.user_id == uid)).all()
        return jsonify([dict(r._mapping) for r in rows])

    @app.route("/api/preview")
    def api_preview():
        if current_user_id() is None:
            return jsonify(error="authentification requise"), 401
        target = urlparse(request.args.get("url", ""))
        # Correctif VULN-05 : HTTPS uniquement, domaine sur liste blanche,
        # pas de redirection (qui permettrait de sortir de la liste blanche)
        if target.scheme != "https" or (target.hostname or "") not in allowed_hosts:
            return jsonify(error="URL non autorisee"), 400
        safe_url = f"https://{target.hostname}{target.path or '/'}"
        # Exception documentee (docs/politique-securite.md) : l'URL est reconstruite
        # a partir d'un domaine de la liste blanche, l'alerte SSRF est un faux positif.
        resp = requests.get(safe_url, timeout=5, allow_redirects=False)  # nosemgrep
        return jsonify(status=resp.status_code, extrait=resp.text[:500])

    return app
