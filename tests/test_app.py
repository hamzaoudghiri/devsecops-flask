import pytest

from app import create_app


@pytest.fixture
def client(tmp_path):
    app = create_app(database_url=f"sqlite:///{tmp_path / 'test.db'}")
    app.config["TESTING"] = True
    return app.test_client()


def register_and_login(client):
    client.post("/register", data={"username": "alice", "password": "motdepasse"})
    return client.post(
        "/login", data={"username": "alice", "password": "motdepasse"}
    )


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
    client.post("/register", data={"username": "bob", "password": "secret"})
    resp = client.post("/login", data={"username": "bob", "password": "faux"})
    assert "Identifiants invalides" in resp.get_data(as_text=True)


def test_creation_note_et_api(client):
    register_and_login(client)
    client.post("/notes", data={"title": "Courses", "content": "Pain, lait"})
    resp = client.get("/api/notes")
    assert resp.status_code == 200
    data = resp.get_json()
    assert len(data) == 1
    assert data[0]["title"] == "Courses"


def test_api_refuse_sans_connexion(client):
    assert client.get("/api/notes").status_code == 401
