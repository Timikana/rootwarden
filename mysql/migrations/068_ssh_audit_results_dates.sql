-- ============================================================
-- Migration 068 - ssh_audit_results : created_at ET audited_at, partout
-- ============================================================
-- Deux historiques de schema coexistent pour cette table.
--
--   init.sql   cree created_at (defaut CURRENT_TIMESTAMP) sans audited_at.
--              La 041 ajoute ensuite audited_at avec un defaut NULL.
--              Aucun INSERT ne la renseigne : chaque nouvel audit porte
--              audited_at NULL, et les lecteurs qui trient ou filtrent
--              dessus (historique, tendance 30 jours) ne le voient pas.
--   021        cree audited_at (defaut CURRENT_TIMESTAMP) sans created_at.
--              drift.py et le portail trient sur created_at : colonne
--              inconnue sur cette base.
--
-- Apres cette migration, les deux bases portent les deux colonnes, remplies
-- pour les lignes existantes, avec CURRENT_TIMESTAMP comme defaut. Les
-- INSERT du backend renseignent audited_at explicitement.
--
-- Idempotente. Un ADD COLUMN sur une colonne presente leve 1060, tolere par
-- db_migrate.py. Une colonne ajoutee l est d abord SANS defaut (NULL), pour
-- etre remplie depuis sa jumelle - et non avec l heure de la migration.
-- Audit du 2026-11-24, BUG-PY-7.

ALTER TABLE ssh_audit_results ADD COLUMN created_at TIMESTAMP NULL DEFAULT NULL;
ALTER TABLE ssh_audit_results ADD COLUMN audited_at TIMESTAMP NULL DEFAULT NULL;
UPDATE ssh_audit_results SET audited_at = created_at WHERE audited_at IS NULL AND created_at IS NOT NULL;
UPDATE ssh_audit_results SET created_at = audited_at WHERE created_at IS NULL AND audited_at IS NOT NULL;
ALTER TABLE ssh_audit_results MODIFY COLUMN created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP;
ALTER TABLE ssh_audit_results MODIFY COLUMN audited_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP;
