-- ============================================================
-- Migration 078 - association ChatOps confirmee par son titulaire
-- ============================================================
-- Un administrateur pouvait associer SON identifiant de messagerie au compte
-- d un collegue, puis approuver sa propre demande sous ce nom. Une association
-- ne vaut desormais que si le titulaire du compte l a posee lui-meme.
--
-- confirmed_at  NULL   association ancienne, sans effet tant que le titulaire
--                      ne l a pas confirmee depuis la page ChatOps
--               date   posee ou confirmee par le titulaire
-- Les lignes deja presentes gardent NULL : rien ne dit qui les a posees.
-- Idempotente : colonne ajoutee seulement si absente.

SET @col = (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'chatops_users' AND COLUMN_NAME = 'confirmed_at');
SET @sql = IF(@col = 0, 'ALTER TABLE chatops_users ADD COLUMN confirmed_at TIMESTAMP NULL DEFAULT NULL', 'SELECT 1');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
