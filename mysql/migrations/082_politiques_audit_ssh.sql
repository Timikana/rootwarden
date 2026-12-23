-- ============================================================
-- Migration 082 - ssh_audit_policies : la forme que lit le code
-- ============================================================
-- init.sql creait la table avec une colonne nommee action et un auteur
-- numerique. La migration 021 et le backend emploient policy et le nom de
-- l auteur. Le CREATE TABLE IF NOT EXISTS de la 021 trouvait la table deja la :
-- sur toute base nee apres la v1.11.0, enregistrer ou lire une politique
-- d audit SSH echouait, et « ignorer » n avait aucun effet.
--
-- Idempotente : 1060, 1061 et 1091 sont toleres par db_migrate.py.

ALTER TABLE ssh_audit_policies ADD COLUMN policy ENUM('audit','ignore') NOT NULL DEFAULT 'audit' AFTER directive;

SET @col = (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ssh_audit_policies' AND COLUMN_NAME = 'action');
SET @sql = IF(@col > 0, 'UPDATE ssh_audit_policies SET policy = action WHERE action IS NOT NULL', 'SELECT 1');
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
ALTER TABLE ssh_audit_policies DROP COLUMN action;

-- updated_by porte un nom : il ne reference plus users.
SET @fk = (SELECT CONSTRAINT_NAME FROM INFORMATION_SCHEMA.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ssh_audit_policies' AND COLUMN_NAME = 'updated_by' AND REFERENCED_TABLE_NAME = 'users' LIMIT 1);
SET @sql = IF(@fk IS NULL, 'SELECT 1', CONCAT('ALTER TABLE ssh_audit_policies DROP FOREIGN KEY `', @fk, '`'));
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
ALTER TABLE ssh_audit_policies DROP INDEX updated_by;
ALTER TABLE ssh_audit_policies MODIFY COLUMN updated_by VARCHAR(100) NULL DEFAULT NULL;
ALTER TABLE ssh_audit_policies MODIFY COLUMN reason VARCHAR(500) NULL DEFAULT NULL;
ALTER TABLE ssh_audit_policies ADD INDEX idx_directive (directive);
