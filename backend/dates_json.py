"""
dates_json.py - La forme des dates dans les reponses JSON de l'API.

Le backend et MySQL ecrivent en UTC, dans des colonnes SANS fuseau. Rendues sans
decalage, ces dates etaient lues comme des heures locales par le navigateur ; et
une date laissee a Flask partait en anglais (« Tue, 23 Dec 2026 10:00:00 GMT »).

Une route rend donc le `datetime` tel quel : il part ici en ISO 8601 AVEC son
decalage. Une date seule reste un jour de calendrier (`AAAA-MM-JJ`).
"""

from datetime import date, datetime, timezone

from flask.json.provider import DefaultJSONProvider


def iso_utc(instant: datetime) -> str:
    """ISO 8601 avec decalage ; une date sans fuseau est en UTC."""
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=timezone.utc)
    return instant.isoformat()


def _defaut(valeur):
    # `datetime` herite de `date` : il se teste d'abord.
    if isinstance(valeur, datetime):
        return iso_utc(valeur)
    if isinstance(valeur, date):
        return valeur.isoformat()
    return DefaultJSONProvider.default(valeur)


class FournisseurJson(DefaultJSONProvider):
    default = staticmethod(_defaut)


def installe(app) -> None:
    app.json = FournisseurJson(app)
