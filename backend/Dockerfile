################################################
# Dockerfile — Backend Python (Flask/Hypercorn)
#
# Multi-stage build :
#   Stage 1 (builder) : installe les dependances dans un venv
#   Stage 2 (runtime) : image slim avec seulement le venv + sources
#
# Image finale : ~180 MB au lieu de ~1.2 GB
################################################

# ── Stage 1 : Builder ────────────────────────────────────────
# IMAGE DE BASE PAR ETIQUETTE, PAS PAR DIGEST — un arbitrage, pas un oubli.
# Ce commentaire annoncait un « pin par digest » (A06-NEW-02) qui n'a jamais
# ete applique (audit 2026-11-24, INF-12). Le choix en place est l'inverse :
# maj.sh construit avec `build --pull`, et c'est ce qui fait arriver les
# correctifs de l'image de base (mesure du 2026-10-21 : 16 failles critiques
# corrigeables de moins apres reconstruction). Un digest fige les supprimerait
# jusqu'au prochain epinglage manuel. Qui prefere la reproductibilite au bit
# pres l'obtient par scripts/pin-docker-digests.sh --apply (OPERATIONS.md §4),
# en acceptant de re-epingler a chaque correctif amont.
FROM python:3.13-slim AS builder

LABEL maintainer="Timikana" \
      org.opencontainers.image.title="RootWarden Python Backend" \
      org.opencontainers.image.description="Backend Flask/Hypercorn pour RootWarden" \
      org.opencontainers.image.source="https://github.com/Timikana/rootwarden"

WORKDIR /build

# Dependances systeme pour compiler les packages C (paramiko, pynacl, cryptography)
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libffi-dev libssl-dev \
 && rm -rf /var/lib/apt/lists/*

# Creer un virtualenv pour isoler les deps
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Installer les dependances Python dans le venv
COPY requirements.txt requirements-dev.txt ./
# `gunicorn` n'est plus installe : le backend tourne sous hypercorn, et gunicorn
# n'etait reference NULLE PART (mesure du 2026-10-21) — de la surface inutile.
RUN pip install --no-cache-dir -r requirements.txt
# OUTILS DE TEST : HORS de l'image de production (audit 2026-11-24, INF-14).
# pytest et pytest-cov etaient dans requirements.txt, donc dans chaque image
# deployee. Une image de DEVELOPPEMENT les recoit avec OUTILS_TEST=1
# (docker-compose.yml le lit dans srv-docker.env).
ARG OUTILS_TEST=0
RUN if [ "$OUTILS_TEST" = "1" ]; then pip install --no-cache-dir -r requirements-dev.txt; fi


# ── Stage 2 : Runtime ────────────────────────────────────────
FROM python:3.13-slim

WORKDIR /app

# Dependances runtime uniquement (pas de compilateur)
# libxml2-utils : fournit xmllint pour la validation XML (module Wazuh)
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssl curl gosu libxml2-utils \
 && rm -rf /var/lib/apt/lists/*

# Copier le virtualenv depuis le builder
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
# PIP N'A RIEN A FAIRE DANS L'IMAGE QUI TOURNE. Il ne sert qu'a la construction
# (etage builder). Present deux fois (venv et image Python de base), il embarque
# ses propres copies de certifi, msgpack, urllib3 et setuptools (`pip/_vendor`) :
# Trivy y relevait 1 faille critique et 4 hautes (2026-10-21) — jamais appelees a
# l'execution, mais une surface et un bruit inutiles a chaque scan.
RUN /opt/venv/bin/python -m pip uninstall -y pip \
 && /usr/local/bin/python -m pip uninstall -y pip

# Creer un utilisateur non-root pour le runtime
RUN groupadd -r rootwarden && useradd -r -g rootwarden -d /app -s /sbin/nologin rootwarden

# Creer les repertoires necessaires
RUN mkdir -p /app/ssl /app/logs /app/backups /app/platform_ssh && \
    touch /app/logs/deployment.log \
          /app/logs/iptables.log \
          /app/logs/server.log \
          /app/logs/update_servers.log && \
    chown -R rootwarden:rootwarden /app

# ⛔ PLUS DE CLE TLS GENEREE ICI (audit 2026-11-24, INF-8). Un `RUN openssl req`
# mettait la cle privee dans une COUCHE de l'image : la meme cle pour toutes
# les installations construites depuis ce Dockerfile, et lisible par quiconque
# tire l'image. C'est l'entrypoint qui la genere au premier demarrage si
# /app/ssl est vide — dans le bind mount ./backend/ssl sous Compose, dans un
# volume emptyDir sous Kubernetes (racine en lecture seule).

# Copier le code source
COPY --chown=rootwarden:rootwarden ./ /app

# Entrypoint : fixe les perms des bind mounts puis drop en non-root via gosu
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 5000

# Health check : verifie que l'API repond (route /test sans auth)
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsk https://localhost:5000/test || exit 1

# Le conteneur demarre en root (pour chown les bind mounts)
# puis l'entrypoint exec gosu rootwarden pour le runtime
ENTRYPOINT ["/entrypoint.sh"]
