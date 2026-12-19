import re

import pytest

from app import create_app


@pytest.fixture
def app(tmp_path):
    app = create_app(
        database_url=f"sqlite:///{tmp_path / 'test.db'}", secret_key="cle-de-test"
    )
    app.config["TESTING"] = True
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def get_csrf(client, path="/login"):
    page = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


def post(client, path, data, page="/login"):
    data = dict(data, csrf_token=get_csrf(client, page))
    return client.post(path, data=data)


def register_and_login(client, username="alice", password="motdepasse"):
    post(client, "/register", {"username": username, "password": password})
    return post(client, "/login", {"username": username, "password": password})


# --- Tests fonctionnels ---------------------------------------------------


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}


def test_index_redirige_si_non_connecte(client):
    resp = client.get("/")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_inscription_et_connexion(client):
    resp = register_and_login(client)
    assert resp.status_code == 302
    assert client.get("/").status_code == 200


def test_mauvais_mot_de_passe(client):
    post(client, "/register", {"username": "bob", "password": "secret"})
    resp = post(client, "/login", {"username": "bob", "password": "faux"})
    assert "Identifiants invalides" in resp.get_data(as_text=True)


def test_creation_note_et_api(client):
    register_and_login(client)
    post(client, "/notes", {"title": "Courses", "content": "Pain, lait"}, page="/")
    resp = client.get("/api/notes")
    assert resp.status_code == 200
    data = resp.get_json()
    assert len(data) == 1
    assert data[0]["title"] == "Courses"


def test_api_refuse_sans_connexion(client):
    assert client.get("/api/notes").status_code == 401


def test_recherche(client):
    register_and_login(client)
    post(client, "/notes", {"title": "Courses", "content": "x"}, page="/")
    post(client, "/notes", {"title": "Travail", "content": "y"}, page="/")
    page = client.get("/search?q=Cour").get_data(as_text=True)
    assert "Courses" in page
    assert "Travail" not in page


# --- Tests de non-regression securite (un test par faille corrigee) --------


def test_vuln01_injection_sql_bloquee(app):
    victime = app.test_client()
    register_and_login(victime, "victime", "pass1")
    post(victime, "/notes", {"title": "secret", "content": "confidentiel"}, page="/")

    attaquant = app.test_client()
    register_and_login(attaquant, "attaquant", "pass2")
    page = attaquant.get("/search", query_string={"q": "%' OR 1=1 --"})
    assert "confidentiel" not in page.get_data(as_text=True)


def test_vuln02_xss_echappee(client):
    register_and_login(client)
    post(client, "/notes", {"title": "t", "content": "<script>alert(1)</script>"}, page="/")
    page = client.get("/").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page


def test_vuln03_mot_de_passe_hache_fortement(app, client):
    from sqlalchemy import select

    from app import users

    register_and_login(client)
    with app.extensions["engine"].connect() as conn:
        stored = conn.execute(select(users.c.password)).scalar_one()
    # Hachage Werkzeug (scrypt) avec sel, jamais un MD5 de 32 caracteres hexadecimaux
    assert stored.startswith("scrypt:")
    assert len(stored) > 32


def test_vuln07_cle_secrete_obligatoire(tmp_path, monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError):
        create_app(database_url=f"sqlite:///{tmp_path / 'x.db'}")


def test_vuln05_preview_refuse_url_interne(client):
    register_and_login(client)
    for url in [
        "http://169.254.169.254/latest/meta-data/",
        "https://localhost/",
        "file:///etc/passwd",
    ]:
        resp = client.get("/api/preview", query_string={"url": url})
        assert resp.status_code == 400


def test_vuln08_entetes_de_securite(client):
    resp = client.get("/login")
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_csrf_requis(client):
    resp = client.post("/login", data={"username": "a", "password": "b"})
    assert resp.status_code == 400


def test_secrets_lus_depuis_des_fichiers(tmp_path, monkeypatch):
    cle = tmp_path / "SECRET_KEY"
    cle.write_text("cle-depuis-fichier\n")
    monkeypatch.setenv("SECRET_KEY_FILE", str(cle))
    app = create_app(database_url=f"sqlite:///{tmp_path / 'f.db'}")
    assert app.secret_key == "cle-depuis-fichier"


def test_saisies_trop_longues_refusees_proprement(client):
    """Bug trouve par le DAST (ZAP) : une saisie trop longue provoquait une erreur 500."""
    resp = post(client, "/register", {"username": "a" * 5000, "password": "x"})
    assert resp.status_code == 400
    register_and_login(client)
    resp = post(client, "/notes", {"title": "t" * 5000, "content": "x"}, page="/")
    assert resp.status_code == 400
