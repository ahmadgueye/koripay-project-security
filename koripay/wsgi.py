"""Point d'entrée WSGI (CI / DAST) : gunicorn --workers 1 --bind 127.0.0.1:8000 koripay.wsgi:application

Un seul processus : la clé de signature éphémère et les compteurs de limitation sont en mémoire.
En production : clé fournie via KORIPAY_CLE_PRIVEE_PEM et compteurs partagés (ex. Redis).
"""
import logging
import sys

from .api import create_app

logging.basicConfig(level=logging.INFO, stream=sys.stdout, format="%(message)s")
application = create_app()
