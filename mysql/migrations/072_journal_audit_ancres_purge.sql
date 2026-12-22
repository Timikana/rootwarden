-- ============================================================
-- Migration 072 - ancres de purge du journal d audit
-- ============================================================
-- La purge de retention supprimait les lignes anciennes de user_logs.
-- Le premier maillon restant pointait alors sur une ligne disparue, et
-- la verification declarait la chaine ROMPUE pour toujours.
--
-- Chaque purge ecrit desormais une ancre :
--   purged_through_id  les lignes d identifiant inferieur ou egal sont purgees
--   head_hash          la tete de chaine a cet endroit (ou GENESIS)
--   anchor_hash        HMAC de PURGE|purged_through_id|head_hash, meme cle
--                      que la chaine
-- La verification repart de la derniere ancre. Sans la cle, une ancre ne
-- se forge pas. Supprimer une ancre fait rompre le premier maillon restant.
-- Idempotente : IF NOT EXISTS.

CREATE TABLE IF NOT EXISTS user_logs_anchors (
    id                INT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
    purged_through_id INT          NOT NULL,
    head_hash         VARCHAR(64)  NOT NULL,
    purged_rows       INT          NOT NULL DEFAULT 0,
    anchor_hash       CHAR(64)     NOT NULL,
    created_at        TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_purged_through (purged_through_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
