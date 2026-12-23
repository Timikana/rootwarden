-- ============================================================
-- Migration 081 - qui a pose la politique sudo d un compte distant
-- ============================================================
-- Deux ecrans ecrivent le meme fichier sudoers : Politiques (cette table) et
-- Permissions (user_machine_access.sudo_preset, applique au deploiement des
-- cles). Un deploiement effacait en silence une politique de l ecran
-- Politiques. Il inscrit desormais ici ce qu il pose, et respecte ce que
-- l ecran Politiques a pose (regle : backend/magasin_sudo.py).
--
-- origine  politiques   posee depuis l ecran Politiques (les lignes deja
--                       presentes le sont toutes : lui seul ecrivait ici)
--          deploiement  prereglage de Permissions, pose par un deploiement
-- Idempotente : colonne ajoutee seulement si absente.

SET @col = (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'server_user_sudo_policies' AND COLUMN_NAME = 'origine');
SET @sql = IF(@col = 0, 'ALTER TABLE server_user_sudo_policies ADD COLUMN origine ENUM(''politiques'',''deploiement'') NOT NULL DEFAULT ''politiques'' AFTER enabled', 'SELECT 1');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
