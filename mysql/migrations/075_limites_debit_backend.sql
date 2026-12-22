-- ============================================================
-- Migration 075 - limites de debit partagees par les workers du backend
-- ============================================================
-- Le backend tourne en 4 workers. L anti-rafale des scans CVE vivait dans la
-- memoire de chaque processus : la limite annoncee valait quatre fois moins
-- que la limite reelle. Une ligne par cle (par exemple cve_scan suivi de l
-- identifiant du compte) porte l instant du dernier passage, en secondes.
-- Idempotente : IF NOT EXISTS.

CREATE TABLE IF NOT EXISTS backend_rate_limits (
    cle        VARCHAR(100) NOT NULL,
    dernier_at DOUBLE       NOT NULL,
    PRIMARY KEY (cle)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
