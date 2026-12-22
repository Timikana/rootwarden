-- ============================================================
-- Migration 073 - verification TLS de l agent Centreon, choix explicite
-- ============================================================
-- Audit n°2, L2-22 : la configuration generee pour l agent Centreon posait
-- tls insecure true EN DUR, la verification du certificat etait donc
-- desactivee sans choix possible.
--
-- La colonne porte ce choix.
--   1  verification desactivee (comportement historique)
--   0  verification active
-- Les lignes DEJA presentes prennent 1 a l ajout de la colonne : un agent en
-- place ne perd pas sa connexion au prochain redeploiement. Le defaut passe
-- ensuite a 0 : une configuration creee apres cette migration verifie le
-- certificat.
-- Idempotente : colonne ajoutee seulement si absente, defaut repose a chaque
-- passage sans toucher aux lignes.

SET @col = (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'supervision_config' AND COLUMN_NAME = 'centreon_tls_insecure');
SET @sql = IF(@col = 0, 'ALTER TABLE supervision_config ADD COLUMN centreon_tls_insecure TINYINT(1) NOT NULL DEFAULT 1 AFTER centreon_port', 'SELECT 1');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

ALTER TABLE supervision_config ALTER COLUMN centreon_tls_insecure SET DEFAULT 0;
