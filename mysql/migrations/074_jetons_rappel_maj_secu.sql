-- ============================================================
-- Migration 074 - jeton du rappel de mise a jour de securite, par machine
-- ============================================================
-- Le cron pose par /schedule_advanced_security_update rappelle le backend
-- (/update_security_exec) avec un jeton. Ce jeton etait un HMAC statique de
-- SECRET_KEY, ecrit en clair dans un fichier cron.d lisible par tous les
-- comptes de la machine geree, et sans expiration.
--
-- Desormais chaque planification tire un jeton aleatoire, range sur la machine
-- dans un fichier 0600 root. Cette table n en garde que l EMPREINTE SHA-256,
-- avec une expiration pour une execution unique. Replanifier remplace la ligne,
-- retirer la planification la supprime.
-- Idempotente : IF NOT EXISTS.

CREATE TABLE IF NOT EXISTS update_exec_tokens (
    machine_id  INT       NOT NULL,
    token_hash  CHAR(64)  NOT NULL,
    expires_at  DATETIME  NULL DEFAULT NULL,
    created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (machine_id),
    FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
