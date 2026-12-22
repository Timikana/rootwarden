# Mock de l'API OpenCVE (profil compose `preprod` uniquement).
#
# Audit 2026-11-24, INF-13 : l'image tournait en root et installait `flask`
# sans version — chaque construction tirait la derniere publiee. Versions
# FIXEES (les memes que backend/requirements.txt) et utilisateur sans
# privilege : le service n'ecrit rien et ecoute sur 9090 (> 1024).
# Base alignee sur le backend (python:3.13-slim), audit n°2 L7-28.
FROM python:3.13-slim
WORKDIR /app
RUN pip install --no-cache-dir flask==3.1.3 werkzeug==3.1.9 \
 && useradd --system --no-create-home --shell /usr/sbin/nologin mock
COPY app.py .
USER mock
EXPOSE 9090
CMD ["python", "app.py"]
