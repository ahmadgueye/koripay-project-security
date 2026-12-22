"""Construit rapport/rapport.pdf : Markdown -> HTML (pandoc) -> PDF (Chrome sans interface).

Usage : python scripts/construire_rapport.py --auteurs "Nom 1 · Nom 2" --depot URL [--ci "texte"]
"""
import argparse
import shutil
# Exceptions bandit justifiées : appel d'outils locaux (pandoc, Chrome), sans shell, sans entrée externe.
import subprocess  # nosec B404
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
DOSSIER = RACINE / "rapport"
CHROMES = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "google-chrome", "chromium"]


def chrome():
    for c in CHROMES:
        if Path(c).exists() or shutil.which(c):
            return c
    sys.exit("Chrome/Chromium introuvable")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--auteurs", required=True)
    p.add_argument("--depot", required=True)
    p.add_argument("--ci", default="")
    a = p.parse_args()

    source = (DOSSIER / "rapport.md").read_text(encoding="utf-8")
    source = (source.replace("{{AUTEURS}}", a.auteurs).replace("{{DEPOT}}", a.depot)
              .replace("{{RESULTAT_CI}}", a.ci))
    temp_md, html, pdf = DOSSIER / "_rapport.md", DOSSIER / "_rapport.html", DOSSIER / "rapport.pdf"
    temp_md.write_text(source, encoding="utf-8")
    try:
        cmd_pandoc = ["pandoc", temp_md.name, "-o", html.name, "--standalone", "--embed-resources",
                      "--css", "style.css", "--from", "markdown+fenced_divs"]
        cmd_chrome = [chrome(), "--headless", "--disable-gpu", "--no-pdf-header-footer",
                      f"--print-to-pdf={pdf}", html.as_uri()]
        subprocess.run(cmd_pandoc, cwd=DOSSIER, check=True)  # nosec B603
        subprocess.run(cmd_chrome, check=True, capture_output=True)  # nosec B603
    finally:
        temp_md.unlink(missing_ok=True)
        html.unlink(missing_ok=True)
    print(f"rapport écrit : {pdf}")


if __name__ == "__main__":
    main()
