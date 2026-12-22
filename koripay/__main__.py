"""Lancement local : python -m koripay  ->  http://127.0.0.1:8000/v1/sante (boucle locale uniquement)."""
from .wsgi import application

if __name__ == "__main__":
    application.run(host="127.0.0.1", port=8000, debug=False)
