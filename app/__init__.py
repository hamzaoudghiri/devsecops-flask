import hashlib
import os

import requests
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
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
    text,
)

metadata = MetaData()

users = Table(
    "users",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("username", String(80), unique=True, nullable=False),
    Column("password", String(128), nullable=False),
)

notes = Table(
    "notes",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("user_id", Integer, nullable=False),
    Column("title", String(200), nullable=False),
    Column("content", Text, nullable=False),
)


def hash_password(password):
    # VULN-03 : MD5 est un algorithme de hachage faible pour les mots de passe
    return hashlib.md5(password.encode()).hexdigest()


def create_app(database_url=None):
    app = Flask(__name__)
    # VULN-07 : cle secrete par defaut codee en dur
    app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-key")

    url = database_url or os.environ.get("DATABASE_URL", "sqlite:///dev.db")
    engine = create_engine(url)
    metadata.create_all(engine)

    def current_user_id():
        return session.get("user_id")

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
                    conn.execute(
                        insert(users).values(
                            username=username, password=hash_password(password)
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
                    select(users.c.id).where(
                        users.c.username == username,
                        users.c.password == hash_password(password),
                    )
                ).first()
            if user:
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
        # VULN-01 : injection SQL, la saisie est concatenee dans la requete
        sql = (
            "SELECT id, user_id, title, content FROM notes "
            f"WHERE user_id = {uid} AND title LIKE '%{q}%'"
        )
        with engine.connect() as conn:
            rows = conn.execute(text(sql)).all()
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
        url = request.args.get("url", "")
        # VULN-05 : SSRF, l'URL fournie par l'utilisateur est appelee sans controle
        resp = requests.get(url, timeout=5)
        return jsonify(status=resp.status_code, extrait=resp.text[:500])

    return app
