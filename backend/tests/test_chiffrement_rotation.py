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
    """Retrocompatibilite : une ancienne cle brute (non hex) reste lue en UTF-8.
    Le blob est ecrit comme AVANT le refus d'ecriture (cle non conforme)."""
    avant = cles(ANCIENNE_BRUTE)
    avant.refus_ecriture = None
    blob = avant.encrypt_password('secret')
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


def _outil_et_conn(lignes, ecrits):
    import sys
    sys.path.insert(0, str(_CHEMIN.parent))
    import rechiffrer_secrets as outil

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

    return outil, _Conn()


def test_les_cibles_couvrent_supervision_et_wazuh():
    """Une colonne chiffree absente des CIBLES meurt au retrait de OLD_SECRET_KEY."""
    import sys
    sys.path.insert(0, str(_CHEMIN.parent))
    import rechiffrer_secrets as outil

    couvertes = {(t, c) for t, _pk, cols, _o in outil.CIBLES for c in cols}
    assert {('machines', 'password'), ('machines', 'root_password'),
            ('supervision_config', 'tls_psk_value'),
            ('supervision_config', 'telegraf_output_token'),
            ('wazuh_config', 'registration_password'),
            ('wazuh_config', 'api_password')} <= couvertes


def test_wazuh_l_enveloppe_aes_est_retiree_puis_remise(cles):
    ancien = 'aes:' + cles(ANCIENNE).encrypt_password('mdp-wazuh')
    e = cles(NOUVELLE, ANCIENNE)
    ecrits = []
    outil, conn = _outil_et_conn([{'id': 1, 'registration_password': ancien, 'api_password': None}], ecrits)

    b = outil.rechiffre_table(conn, e, 'wazuh_config', 'id', ('registration_password', 'api_password'),
                              True, enveloppe='aes:')

    assert (b['rechiffrees'], b['illisibles']) == (1, [])
    nouveau = ecrits[0][0]
    assert nouveau.startswith('aes:')
    # Le lecteur `wazuh.py:_dec` retire 'aes:' puis dechiffre, sous la SEULE nouvelle cle.
    assert cles(NOUVELLE).decrypt_password(nouveau[4:]) == 'mdp-wazuh'


def test_TEMOIN_wazuh_sans_enveloppe_la_valeur_est_illisible(cles):
    ancien = 'aes:' + cles(ANCIENNE).encrypt_password('mdp-wazuh')
    outil, conn = _outil_et_conn([{'id': 1, 'registration_password': ancien}], [])

    b = outil.rechiffre_table(conn, cles(NOUVELLE, ANCIENNE), 'wazuh_config', 'id',
                              ('registration_password',), True)

    assert b['illisibles'] == [(1, 'registration_password')]


def test_jeton_telegraf_en_clair_historique_laisse_tel_quel(cles):
    ancien = cles(ANCIENNE).encrypt_password('jeton-chiffre')
    ecrits = []
    outil, conn = _outil_et_conn([{'id': 1, 'telegraf_output_token': 'jeton-en-clair'},
                                  {'id': 2, 'telegraf_output_token': ancien}], ecrits)

    b = outil.rechiffre_table(conn, cles(NOUVELLE, ANCIENNE), 'supervision_config', 'id',
                              ('telegraf_output_token',), True, clair_herite_tolere=True)

    assert (b['illisibles'], b['rechiffrees']) == ([], 1)
    assert [p[1] for p in ecrits] == [2]

    # Temoin : sans l'option, le clair se lit comme un CBC herite et echoue.
    outil, conn = _outil_et_conn([{'id': 1, 'telegraf_output_token': 'jeton-en-clair'}], [])
    b = outil.rechiffre_table(conn, cles(NOUVELLE, ANCIENNE), 'supervision_config', 'id',
                              ('telegraf_output_token',), True)
    assert b['illisibles'] == [(1, 'telegraf_output_token')]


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


# ── Alignement portail : ecriture refusee sous une cle non conforme ──────────

@pytest.mark.parametrize('cle', [ANCIENNE_BRUTE, 'ab' * 16, 'g1' * 32, 'A' * 65])
def test_une_cle_non_conforme_refuse_l_ecriture(cles, cle):
    e = cles(cle)
    with pytest.raises(enc_mod.CleNonConforme, match='64 caracteres hexadecimaux'):
        e.encrypt_password('secret')
    with pytest.raises(enc_mod.CleNonConforme):
        e.encrypt_password('secret', use_sodium=False)


def test_TEMOIN_une_cle_de_64_hexadecimaux_ecrit(cles):
    e = cles(NOUVELLE)
    assert e.refus_ecriture is None
    assert e.decrypt_password(e.encrypt_password('secret')) == 'secret'


def test_une_cle_non_conforme_lit_encore_les_secrets_existants(cles):
    """Lecture toleree : un blob ecrit sous la cle reste lisible, rien n'est coupe."""
    avant = cles(ANCIENNE_BRUTE)
    avant.refus_ecriture = None
    blob = avant.encrypt_password('ancien')
    apres = cles(ANCIENNE_BRUTE)
    assert apres.refus_ecriture and apres.decrypt_password(blob) == 'ancien'


def test_le_rechiffrement_s_arrete_sur_une_cle_non_conforme(cles):
    import importlib.util as iu
    spec = iu.spec_from_file_location('rechiffrer_reel', _CHEMIN.parent / 'rechiffrer_secrets.py')
    rs = iu.module_from_spec(spec)
    spec.loader.exec_module(rs)
    e = cles(ANCIENNE_BRUTE)
    blob = 'aes:' + _cbc(ANCIENNE_BRUTE.encode()[:32], _pkcs7(b'herite'))

    class _Cur:
        def execute(self, *a):
            pass

        def fetchall(self):
            return [{'id': 1, 'password': blob}]

    class _Conn:
        def cursor(self, **k):
            return _Cur()
    with pytest.raises(enc_mod.CleNonConforme):
        rs.rechiffre_table(_Conn(), e, 'machines', 'id', ('password',), appliquer=False)


# ── Rotation depuis une cle NON conforme (audit n°3, P6-14) ─────────────────
#
# Vecteurs produits par le portail lui-meme (CleSecrete::pourLecture, HKDF,
# secretbox, nonce fixe) : le clair est « mdp-portail ».
_NONCE = 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH'
SOUS_CLE_NULLE = 'sodium:' + _NONCE + '+8BMXKbW2zO0pPBnd3mht1o/i8ZQE743snge'
DU_PORTAIL = [('ab' * 16, 'sodium:' + _NONCE + 'ArPsUP3NEXtAWzs1koVvLz09mIGvRhaHhmga'),
              (ANCIENNE_BRUTE, SOUS_CLE_NULLE),
              ('c4' * 40, 'sodium:' + _NONCE + 'qNRM/lfl7W3RVP1KkzkL8DMkb8rG21rvGYBz'),
              ('a' * 65, SOUS_CLE_NULLE)]


@pytest.mark.parametrize('ancienne,blob', DU_PORTAIL, ids=['32 hexa', 'non hexa', '80 hexa', 'impaire'])
def test_l_outil_recupere_un_secret_ecrit_par_le_portail(cles, ancienne, blob, monkeypatch, caplog):
    from config import Config
    e = cles(NOUVELLE, ancienne)
    # Le service, lui, ne lit pas sous une cle completee par des zeros.
    with pytest.raises(ValueError):
        e.decrypt_password(blob)
    ecrits = []
    outil, conn = _outil_et_conn([{'id': 7, 'password': blob, 'root_password': None}], ecrits)
    conn.close = lambda: None
    monkeypatch.setattr(outil, 'CIBLES', (('machines', 'id', ('password', 'root_password'), {}),))
    monkeypatch.setitem(__import__('sys').modules, 'encryption', enc_mod)
    monkeypatch.setattr('mysql.connector.connect', lambda **k: conn)
    assert Config.OLD_SECRET_KEY == ancienne
    assert outil.main(['--appliquer']) == 0
    assert cles(NOUVELLE).decrypt_password(ecrits[0][0]) == 'mdp-portail'


def test_une_ancienne_cle_conforme_n_ajoute_aucune_lecture(cles):
    e = cles(NOUVELLE, ANCIENNE)
    avant = list(e._cles)
    e.lit_aussi_comme_le_portail()
    assert e._cles == avant
    with pytest.raises(ValueError):
        e.decrypt_password(SOUS_CLE_NULLE)


def test_un_secret_toujours_illisible_est_nomme_avec_la_marche_a_suivre(cles, monkeypatch, caplog):
    perdu = cles('d5' * 32).encrypt_password('x')
    cles(NOUVELLE, ANCIENNE_BRUTE)
    ecrits = []
    outil, conn = _outil_et_conn([{'id': 9, 'password': perdu}], ecrits)
    conn.close = lambda: None
    monkeypatch.setattr(outil, 'CIBLES', (('machines', 'id', ('password',), {}),))
    monkeypatch.setitem(__import__('sys').modules, 'encryption', enc_mod)
    monkeypatch.setattr('mysql.connector.connect', lambda **k: conn)
    assert outil.main(['--appliquer']) == 2
    assert ecrits == []
    assert 'id=9' in caplog.text and 'Valeurs illisibles apres une rotation' in caplog.text


# ── E04 / E07 : les echecs restent des ValueError, jamais un repli ──────────

def test_E04_le_cbc_herite_d_une_autre_cle_leve(cles):
    e = cles(NOUVELLE)
    with pytest.raises(ValueError):
        e.decrypt_php_compatible('aes:' + _cbc(os.urandom(32), _pkcs7(b'autre cle')))
    assert e.decrypt_php_compatible('aes:' + _cbc(bytes.fromhex(NOUVELLE), _pkcs7(b'ok'))) == 'ok'


def test_E07_un_cbc_valide_sous_prefixe_sodium_est_refuse(cles):
    """Un CBC VALIDE presente comme `sodium:` : sans MAC, il ne doit pas s'ouvrir."""
    e = cles(NOUVELLE)
    cbc = _cbc(bytes.fromhex(NOUVELLE), _pkcs7(b'sans-integrite'))
    assert e.decrypt_cbc_herite(cbc) == 'sans-integrite', 'temoin : le CBC est valide'
    with pytest.raises(ValueError):
        e.decrypt_password('sodium:' + cbc)
