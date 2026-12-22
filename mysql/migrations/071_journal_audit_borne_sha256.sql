-- ============================================================
-- Migration 071 - borne du repli SHA-256 nu du journal d audit
-- ============================================================
-- Le portail acceptait, pour TOUTE ligne de user_logs, une empreinte
-- SHA-256 nue (calculable sans la cle HMAC) en plus du HMAC. Ce repli
-- n existe que pour les lignes scellees avant le passage au HMAC.
-- Qui ecrit en base pouvait donc reforger toute la chaine sans la cle.
--
-- Cette migration FIGE la borne : le plus grand identifiant de user_logs
-- au moment ou elle s applique. Seules les lignes d identifiant inferieur
-- ou egal gardent le repli. Une ligne posterieure ne passe que par le HMAC.
--
-- INSERT IGNORE : rejouer la migration ne deplace jamais la borne.
-- Sur une installation neuve, la table est vide et la borne vaut 0.
-- La variable AUDIT_SHA256_MAX_ID, si elle est posee, l emporte sur
-- cette valeur cote portail.
-- Idempotente : IF NOT EXISTS et INSERT IGNORE.

CREATE TABLE IF NOT EXISTS audit_chain_settings (
    name       VARCHAR(64)  NOT NULL PRIMARY KEY,
    value      VARCHAR(255) NOT NULL,
    created_at TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO audit_chain_settings (name, value)
SELECT 'sha256_legacy_max_id', CAST(COALESCE(MAX(id), 0) AS CHAR) FROM user_logs;
