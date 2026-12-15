from app import create_app

app = create_app()

if __name__ == "__main__":
    # VULN-04 : mode debug actif et ecoute sur toutes les interfaces
    app.run(host="0.0.0.0", port=5000, debug=True)
