"""
horodatage.py - Une date en base (UTC, sans fuseau) ecrite pour un LECTEUR.

Le pendant de `laravel/app/Support/Horodatage.php` : meme variable
(`DISPLAY_TIMEZONE`), meme repli. A n'employer que pour un texte lu par une
personne (courriel) ; l'API rend l'instant avec son decalage (`dates_json.py`).
"""

import os
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

DEFAUT = 'Europe/Paris'


def _fuseau() -> ZoneInfo:
    try:
        return ZoneInfo(os.environ.get('DISPLAY_TIMEZONE', '').strip() or DEFAUT)
    except (ValueError, OSError, KeyError):   # nom inconnu, ou nom qui est un chemin
        return ZoneInfo(DEFAUT)


def nom_fuseau() -> str:
    return _fuseau().key


def _maintenant_utc() -> datetime:
    return datetime.now(timezone.utc)


def affiche(instant: datetime) -> str:
    """« 24/12/2026 09:00 (Europe/Paris) » ; une date sans fuseau est en UTC."""
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=timezone.utc)
    fuseau = _fuseau()
    return f"{instant.astimezone(fuseau).strftime('%d/%m/%Y %H:%M')} ({fuseau.key})"


def maintenant() -> str:
    return affiche(_maintenant_utc())
