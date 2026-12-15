import os
import secrets

from app import create_app

# Lanceur de developpement uniquement (la production utilise gunicorn).
# Une cle aleatoire est generee si SECRET_KEY n'est pas definie : les sessions
# sont perdues a chaque redemarrage, ce qui est acceptable en developpement.
app = create_app(secret_key=os.environ.get("SECRET_KEY") or secrets.token_hex(32))

if __name__ == "__main__":
    # Correctif VULN-04 : debug desactive par defaut, ecoute locale uniquement
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=os.environ.get("FLASK_DEBUG", "0") == "1",
    )
