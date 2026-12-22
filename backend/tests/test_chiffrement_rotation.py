"""
Chiffrement des secrets : rotation de SECRET_KEY et gardes AEAD (audit n°2, L3-01, L3-07, L3-27).

`conftest.py` remplace `encryption` par un MagicMock : ce fichier charge le VRAI
module depuis son fichier, sous un autre nom, et le temoin ci-dessous le verifie.
Les cles sont posees sur `config.Config` (le vrai, jamais simule) le temps d'un test.
"""
import base64
import importlib.util
import os
import pathlib

import pytest
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_CHEMIN = pathlib.Path(__file__).resolve().parents[1] / 'encryption.py'
_spec = importlib.util.spec_from_file_location('encryption_reel_rotation', _CHEMIN)
enc_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(enc_mod)

ANCIENNE = 'a1' * 32            # hexadecimale, 64 caracteres
NOUVELLE = 'b2' * 32
ANCIENNE_BRUTE = 'phrase-de-passe-non-hexa-assez-longue-42'


@pytest.fixture
def cles(monkeypatch):
    from config import Config

    def pose(principale, ancienne=''):
        monkeypatch.setattr(Config, 'SECRET_KEY', principale)
        monkeypatch.setattr(Config, 'OLD_SECRET_KEY', ancienne)
        return enc_mod.Encryption()
    return pose


def _cbc(cle_octets, clair_octets, iv=None):
    """Un blob AES-CBC tel que l'ecrivait l'ancien PHP : base64(IV + chiffre)."""
    iv = iv or os.urandom(16)
    c = Cipher(algorithms.AES(cle_octets), modes.CBC(iv), backend=default_backend()).encryptor()
    return base64.b64encode(iv + c.update(clair_octets) + c.finalize()).decode()


def _pkcs7(b):
    n = 16 - len(b) % 16
    return b + bytes([n]) * n


def test_TEMOIN_le_module_mesure_est_le_vrai():
    assert not hasattr(enc_mod.Encryption, 'assert_called')
    assert callable(enc_mod.interpretations_de_cle)


# ── L3-01 : la rotation documentee ──────────────────────────────────────────

@pytest.mark.parametrize('use_sodium', [True, False], ids=['sodium', 'gcm'])
def test_rotation_relit_les_blobs_de_l_ancienne_cle(cles, use_sodium):
    blob = cles(ANCIENNE).encrypt_password('secret-du-parc', use_sodium=use_sodium)
    assert blob.startswith('sodium:' if use_sodium else 'gcm:')

    apres = cles(NOUVELLE, ANCIENNE)

    assert apres.decrypt_password(blob) == 'secret-du-parc'


@pytest.mark.parametrize('use_sodium', [True, False], ids=['sodium', 'gcm'])
def test_TEMOIN_sans_ancienne_cle_la_rotation_echoue(cles, use_sodium):
    """La meme experience, une seule variable changee : OLD_SECRET_KEY vide."""
    blob = cles(ANCIENNE).encrypt_password('secret-du-parc', use_sodium=use_sodium)
    with pytest.raises(ValueError):
        cles(NOUVELLE).decrypt_password(blob)


def test_rotation_relit_le_cbc_herite_de_l_ancienne_cle(cles):
    blob = 'aes:' + _cbc(bytes.fromhex(ANCIENNE), _pkcs7(b'herite'))
    assert cles(NOUVELLE, ANCIENNE).decrypt_password(blob) == 'herite'
    with pytest.raises(ValueError):
        cles(NOUVELLE).decrypt_password(blob)


def test_rotation_depuis_une_ancienne_cle_non_hexadecimale(cles):
    """Retrocompatibilite : une ancienne cle brute (non hex) reste lue en UTF-8."""
    blob = cles(ANCIENNE_BRUTE).encrypt_password('secret')
    assert cles(NOUVELLE, ANCIENNE_BRUTE).decrypt_password(blob) == 'secret'


def test_une_cle_hexadecimale_a_ses_deux_lectures_decodee_d_abord():
    lectures = enc_mod.interpretations_de_cle(ANCIENNE)
    assert lectures == [bytes.fromhex(ANCIENNE), ANCIENNE.encode()[:32]]
    assert enc_mod.interpretations_de_cle(ANCIENNE_BRUTE) == [ANCIENNE_BRUTE.encode()[:32]]


def test_rechiffre_sous_la_nouvelle_cle_puis_l_ancienne_devient_inutile(cles):
    ancien_blob = cles(ANCIENNE).encrypt_password('a-rechiffrer')
    pendant = cles(NOUVELLE, ANCIENNE)

    nouveau = pendant.rechiffre(ancien_blob)

    assert nouveau and nouveau != ancien_blob
    assert pendant.rechiffre(nouveau) is None, 'deja sous la cle principale'
    assert cles(NOUVELLE).decrypt_password(nouveau) == 'a-rechiffrer'


def test_rechiffre_convertit_le_cbc_herite_en_format_authentifie(cles):
    e = cles(NOUVELLE)
    herite = _cbc(bytes.fromhex(NOUVELLE), _pkcs7(b'vieux'))
    nouveau = e.rechiffre(herite)
    assert nouveau.startswith(('sodium:', 'gcm:'))
    assert e.decrypt_password(nouveau) == 'vieux'


def test_rechiffre_ne_touche_pas_une_valeur_illisible(cles):
    with pytest.raises(ValueError):
        cles(NOUVELLE).rechiffre(cles(ANCIENNE).encrypt_password('x'))


def test_outil_de_rechiffrement_simulation_puis_application(cles):
    import sys
    sys.path.insert(0, str(_CHEMIN.parent))
    import rechiffrer_secrets as outil

    ancien = cles(ANCIENNE).encrypt_password('mdp')
    illisible = cles('c3' * 32).encrypt_password('autre')
    e = cles(NOUVELLE, ANCIENNE)
    lignes = [{'id': 1, 'password': ancien, 'root_password': None},
              {'id': 2, 'password': illisible, 'root_password': ''}]
    ecrits = []

    class _Cur:
        rowcount = 1

        def execute(self, sql, params=None):
            if sql.startswith('UPDATE'):
                ecrits.append(params)

        def fetchall(self):
            return lignes

    class _Conn:
        def cursor(self, **k):
            return _Cur()

        def commit(self):
            pass

    simu = outil.rechiffre_table(_Conn(), e, 'machines', 'id', ('password', 'root_password'), False)
    assert (simu['a_rechiffrer'], ecrits, simu['illisibles']) == (1, [], [(2, 'password')])

    fait = outil.rechiffre_table(_Conn(), e, 'machines', 'id', ('password', 'root_password'), True)
    assert fait['rechiffrees'] == 1 and len(ecrits) == 1
    nouveau, ident, attendu_avant = ecrits[0]
    assert (ident, attendu_avant) == (1, ancien)
    assert cles(NOUVELLE).decrypt_password(nouveau) == 'mdp'


# ── L3-07 : les gardes cryptographiques (E01 a E06) ─────────────────────────

def test_E01_un_tag_gcm_modifie_est_refuse(cles):
    e = cles(NOUVELLE)
    blob = base64.b64decode(e.encrypt_password('integre', use_sodium=False)[4:])
    altere = blob[:-1] + bytes([blob[-1] ^ 1])
    with pytest.raises(ValueError):
        e.decrypt_password('gcm:' + base64.b64encode(altere).decode())


def test_E02_un_padding_pkcs7_incoherent_est_refuse(cles):
    """Dernier octet 2, avant-dernier 7 : un PKCS7 laxiste rendrait un texte."""
    e = cles(NOUVELLE)
    blob = _cbc(bytes.fromhex(NOUVELLE), b'motdepasse12\x01\x03\x07\x02')
    with pytest.raises(ValueError):
        e.decrypt_password('aes:' + blob)
    assert e.decrypt_password('aes:' + _cbc(bytes.fromhex(NOUVELLE), _pkcs7(b'ok'))) == 'ok', 'temoin'


def test_E03_le_nonce_gcm_change_a_chaque_chiffrement(cles):
    e = cles(NOUVELLE)
    nonces = {base64.b64decode(e.encrypt_password('meme', use_sodium=False)[4:])[:12]
              for _ in range(20)}
    assert len(nonces) == 20


def test_E05_le_nonce_sodium_change_a_chaque_chiffrement(cles):
    e = cles(NOUVELLE)
    nonces = {base64.b64decode(e.encrypt_password('meme')[7:])[:24] for _ in range(20)}
    assert len(nonces) == 20


def test_E04_E06_une_valeur_illisible_leve_et_ne_rend_jamais_le_chiffre(cles):
    e = cles(NOUVELLE)
    for blob in ('aes:' + _cbc(os.urandom(32), _pkcs7(b'autre cle')),
                 _cbc(os.urandom(32), _pkcs7(b'sans prefixe')),
                 cles('c3' * 32).encrypt_password('x'),
                 cles('c3' * 32).encrypt_password('x', use_sodium=False)):
        with pytest.raises(ValueError):
            e.decrypt_password(blob)


# ── L3-27 : un blob sodium qui ne s'ouvre pas ne retombe pas sur le CBC ─────

def test_un_sodium_rate_ne_retombe_pas_sur_l_aes_cbc(cles):
    """Valeur forgee : illisible en sodium, mais un CBC VALIDE une fois le
    prefixe ignore par b64decode. L'ancien code la dechiffrait sans MAC."""
    cle = bytes.fromhex(NOUVELLE)
    iv = base64.b64decode('sodiumAA') + os.urandom(10)
    s = _cbc(cle, _pkcs7(b'texte-sans-integrite'), iv=iv)
    assert s.startswith('sodium')
    forge = 'sodium:' + s[6:] + '=='
    e = cles(NOUVELLE)
    assert e.decrypt_cbc_herite(s) == 'texte-sans-integrite', 'temoin : le CBC est valide'
    with pytest.raises(ValueError):
        e.decrypt_password(forge)
